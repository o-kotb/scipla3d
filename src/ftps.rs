//! Implicit-FTPS client, enough of one to drive a Bambu Lab printer.
//!
//! Every Bambu printer runs an FTP server on port 990 with *implicit*
//! TLS — the socket is a TLS socket from the first byte, there is no
//! `AUTH TLS` handshake — a self-signed certificate, the fixed user
//! `bblp` and the machine's LAN access code as the password. Its root
//! is the microSD card. This is the only way to put a sliced file on a
//! printer without going through Bambu's cloud, so it is the transport
//! behind `routes/files.rs`.
//!
//! Two details are worth knowing before touching this file:
//!
//! * **The data connection must resume the control connection's TLS
//!   session.** The firmware refuses a data connection that negotiates
//!   a fresh session, the same way vsftpd's `require_ssl_reuse` does.
//!   That is why every connection in the process shares one
//!   [`rustls::ClientConfig`]: rustls keeps its client session store
//!   inside the config, so sharing it is what makes resumption happen.
//!   Build a config per connection and uploads fail with a bare
//!   `425`/connection reset that looks like a network fault.
//!
//! * **The data connection comes up concurrently with the transfer
//!   reply.** PASV, `connect`, send the command — then await the data
//!   TLS handshake and the `150` on the control channel *at the same
//!   time*. Each sequential order deadlocks one family: the P2 will
//!   not answer a `ClientHello` on a data socket with no transfer to
//!   serve, and the X1 and P2 will not send `150` until the data
//!   connection is up. See [`Ftps::begin_transfer`].
//!
//! * **The firmware closes data connections without `close_notify`.**
//!   rustls reports that as `UnexpectedEof`, which is correct and
//!   pedantic and not useful here, so a clean-looking EOF is accepted
//!   at the end of a transfer.
//!
//! Certificates are not verified, for the same reason `bambu.rs` does
//! not verify them: the printers carry self-signed certificates on a
//! dedicated point-to-point Wi-Fi (補足資料 item ③). Do not lift this
//! module onto a routed network.

use anyhow::{bail, Context, Result};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
};
use tokio_rustls::{client::TlsStream, TlsConnector};

/// Implicit FTPS. Not 21.
const PORT: u16 = 990;
/// Fixed by the firmware; the access code is the password.
const USERNAME: &str = "bblp";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Covers one command/reply exchange, not a whole transfer.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
/// A stalled data socket. Generous: a 30 MB upload over the printers'
/// Wi-Fi is not fast, but it is never silent for a minute.
const DATA_TIMEOUT: Duration = Duration::from_secs(120);

/// One entry in a directory listing.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Entry {
    pub name: String,
    pub size: u64,
    pub directory: bool,
    /// The date column as the server rendered it. Left as text on
    /// purpose: LIST dates have no year for recent files and no
    /// timezone ever, so parsing them would invent precision.
    pub modified: Option<String>,
}

pub struct Ftps {
    control: BufReader<TlsStream<TcpStream>>,
    connector: TlsConnector,
    host: String,
    server_name: rustls::pki_types::ServerName<'static>,
}

impl Ftps {
    /// Log in to a printer. `host` is its address, `access_code` the
    /// LAN access code from `config.toml`.
    pub async fn connect(host: &str, access_code: &str) -> Result<Self> {
        let connector = TlsConnector::from(shared_tls_config());
        let server_name = server_name(host)?;

        let stream = tokio::time::timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect((host, PORT)),
        )
        .await
        .with_context(|| format!("timed out connecting to {host}:{PORT}"))?
        .with_context(|| format!("connecting to {host}:{PORT}"))?;
        stream.set_nodelay(true).ok();

        let tls = tokio::time::timeout(
            CONNECT_TIMEOUT,
            connector.connect(server_name.clone(), stream),
        )
        .await
        .with_context(|| format!("timed out in the TLS handshake with {host}"))?
        .with_context(|| format!("TLS handshake with {host}"))?;

        let mut ftps = Self {
            control: BufReader::new(tls),
            connector,
            host: host.to_owned(),
            server_name,
        };

        ftps.expect(&[220]).await.context("FTP greeting")?;

        // 331 "need password" is the normal answer to USER; a printer
        // with no password set would answer 230 instead.
        let code = ftps.command(&format!("USER {USERNAME}")).await?.code;
        if code == 331 {
            ftps.send(&format!("PASS {access_code}")).await?;
            ftps.expect(&[230])
                .await
                .context("the printer rejected the access code")?;
        } else if code != 230 {
            bail!("unexpected reply {code} to USER");
        }

        // Binary, and encrypt the data channel too. PBSZ must precede
        // PROT and must be 0 over TLS.
        ftps.command_ok("TYPE I", &[200]).await?;
        ftps.command_ok("PBSZ 0", &[200]).await?;
        ftps.command_ok("PROT P", &[200]).await?;

        tracing::debug!(host, "logged in over FTPS");
        Ok(ftps)
    }

    /// Directory listing. `path` is relative to the SD card root; pass
    /// `""` for the root itself.
    pub async fn list(&mut self, path: &str) -> Result<Vec<Entry>> {
        let socket = self.open_data().await?;
        let command = if path.is_empty() {
            "LIST".to_owned()
        } else {
            format!("LIST {path}")
        };
        let mut data = self.begin_transfer(socket, &command).await?;

        let mut text = Vec::new();
        tokio::time::timeout(DATA_TIMEOUT, data.read_to_end(&mut text))
            .await
            .context("timed out reading the directory listing")?
            .or_else(tolerate_missing_close_notify)
            .context("reading the directory listing")?;

        // Close our half before asking for the 226. The X1 and P2 run a
        // vsftpd that finishes its own TLS shutdown before it reports
        // the transfer complete, so it says nothing at all until this
        // `close_notify` reaches it — the whole listing arrives and then
        // the control channel sits silent until the timeout. The P1
        // answers either way.
        let _ = tokio::time::timeout(Duration::from_secs(5), data.shutdown()).await;
        drop(data);

        self.expect(&[226, 250]).await?;

        Ok(String::from_utf8_lossy(&text)
            .lines()
            .filter_map(parse_list_line)
            .collect())
    }

    /// Upload everything `source` yields to `path` (relative to the SD
    /// card root), replacing whatever was there.
    ///
    /// Takes a reader rather than a buffer so that a 200 MB print does
    /// not have to exist in memory twice — or, on a Pi serving several
    /// students at once, several times over.
    pub async fn store<R>(&mut self, path: &str, source: &mut R) -> Result<()>
    where
        R: tokio::io::AsyncRead + Unpin,
    {
        let socket = self.open_data().await?;
        let mut data = self
            .begin_transfer(socket, &format!("STOR {path}"))
            .await?;

        let wrote = async {
            tokio::io::copy(source, &mut data).await?;
            data.flush().await?;
            // Half-closing tells the server the file is complete. It is
            // also what makes it answer 226 rather than waiting.
            data.shutdown().await
        };
        tokio::time::timeout(DATA_TIMEOUT, wrote)
            .await
            .inspect_err(|_| {
                // A transfer that dies used to leave nothing behind but
                // the caller's error. The host is what tells one
                // printer's bad radio from a fleet-wide problem.
                tracing::warn!(host = %self.host, path, "the data connection stalled");
            })
            .with_context(|| format!("timed out uploading {path}"))?
            .or_else(tolerate_missing_close_notify)
            .with_context(|| format!("uploading {path}"))?;
        drop(data);

        self.expect(&[226, 250])
            .await
            .with_context(|| format!("the printer did not accept {path}"))?;
        Ok(())
    }

    /// Create a directory, tolerating one that is already there.
    ///
    /// `MKD` on an existing directory is an error by the letter of the
    /// protocol and a no-op by intent, so both are success here. A
    /// genuine refusal is not swallowed: the `STOR` that follows will
    /// fail against a directory that does not exist, and with a better
    /// message than this could give.
    pub async fn ensure_dir(&mut self, path: &str) -> Result<()> {
        let path = path.trim_matches('/');
        if path.is_empty() {
            return Ok(());
        }
        let reply = self.command(&format!("MKD {path}")).await?;
        match reply.code {
            // 257 "created" is the protocol's answer and what the
            // firmware gives for a directory at the card root; 250 is
            // what it gives for one a level down, measured on #4 when
            // uploads moved into `<managed>/<uploader>/`, and the
            // directory really is there afterwards. 550/521 are the two
            // spellings of "it is already there" that it also uses.
            200 | 250 | 257 | 521 | 550 => Ok(()),
            code => bail!("MKD {path} refused with {code}: {}", reply.text.trim()),
        }
    }

    /// Delete one file. A 550 (no such file) is reported as an error;
    /// callers that do not care should ignore it.
    pub async fn delete(&mut self, path: &str) -> Result<()> {
        self.command_ok(&format!("DELE {path}"), &[250, 200]).await
    }

    /// Free space is not exposed by the firmware, so this is the
    /// closest thing: does the file exist, and how big is it.
    pub async fn size(&mut self, path: &str) -> Result<Option<u64>> {
        let reply = self.command(&format!("SIZE {path}")).await?;
        if reply.code != 213 {
            return Ok(None);
        }
        Ok(reply
            .text
            .split_whitespace()
            .nth(1)
            .and_then(|n| n.parse().ok()))
    }

    /// Close the session politely. Failure is ignored: the transfer
    /// that mattered has already been acknowledged.
    pub async fn quit(mut self) {
        let _ = self.send("QUIT").await;
        let _ = tokio::time::timeout(Duration::from_secs(2), self.expect(&[221])).await;
    }

    // --- plumbing ----------------------------------------------------

    /// PASV, then the bare TCP data connection. The TLS handshake on
    /// it is deliberately *not* done here — see [`Self::begin_transfer`].
    async fn open_data(&mut self) -> Result<TcpStream> {
        let reply = self.command("PASV").await?;
        if reply.code != 227 {
            bail!("PASV refused with {}: {}", reply.code, reply.text.trim());
        }
        let port = parse_pasv_port(&reply.text)
            .with_context(|| format!("could not read a port out of \"{}\"", reply.text.trim()))?;

        // The address in the PASV reply is deliberately ignored. A
        // printer that has been through a NAT (or simply reports the
        // wrong interface) advertises an address we cannot reach, while
        // the one we are already talking to is known to work.
        let stream = tokio::time::timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect((self.host.as_str(), port)),
        )
        .await
        .with_context(|| format!("timed out opening a data connection to {}:{port}", self.host))?
        .with_context(|| format!("opening a data connection to {}:{port}", self.host))?;
        stream.set_nodelay(true).ok();

        Ok(stream)
    }

    /// Send a transfer command, then bring the data connection up: the
    /// TLS handshake on it and the `125`/`150` on the control channel
    /// are awaited *together*, and that is the whole point.
    ///
    /// The three families order those two events differently and each
    /// of them deadlocks one of the sequential orders. Handshaking
    /// first hangs on the P2 series, which will not answer a
    /// `ClientHello` on a data socket it has no transfer to serve.
    /// Waiting for the reply first hangs on the X1 and the P2, which
    /// do not send `150` until the data connection is up. Awaiting
    /// both at once is the only order that works on all of them, and
    /// it is what curl does.
    async fn begin_transfer(
        &mut self,
        socket: TcpStream,
        command: &str,
    ) -> Result<TlsStream<TcpStream>> {
        self.send(command).await?;

        // Cloned so the handshake future does not borrow `self`, which
        // the reply future needs mutably.
        let connector = self.connector.clone();
        let server_name = self.server_name.clone();

        let handshake = async move {
            tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, socket))
                .await
                .context("timed out in the data connection TLS handshake")?
                .context("data connection TLS handshake (the session was probably not resumed)")
        };
        // 125 "transfer starting" or 150 "opening data connection".
        let reply = async { self.expect(&[125, 150]).await };

        let (data, _) = tokio::try_join!(handshake, reply)?;
        Ok(data)
    }

    async fn send(&mut self, line: &str) -> Result<()> {
        let wire = format!("{line}\r\n");
        tokio::time::timeout(COMMAND_TIMEOUT, self.control.get_mut().write_all(wire.as_bytes()))
            .await
            .context("timed out sending an FTP command")?
            .context("sending an FTP command")?;
        Ok(())
    }

    async fn command(&mut self, line: &str) -> Result<Reply> {
        self.send(line).await?;
        self.reply().await
    }

    async fn command_ok(&mut self, line: &str, accept: &[u16]) -> Result<()> {
        self.send(line).await?;
        self.expect(accept)
            .await
            .with_context(|| format!("FTP command \"{}\" failed", first_word(line)))?;
        Ok(())
    }

    async fn expect(&mut self, accept: &[u16]) -> Result<Reply> {
        let reply = self.reply().await?;
        if !accept.contains(&reply.code) {
            bail!("expected {accept:?}, got {}: {}", reply.code, reply.text.trim());
        }
        Ok(reply)
    }

    /// One reply, joining the continuation lines of a multi-line one.
    async fn reply(&mut self) -> Result<Reply> {
        let first = self.read_line().await?;
        let code: u16 = first
            .get(..3)
            .and_then(|c| c.parse().ok())
            .with_context(|| format!("malformed FTP reply \"{}\"", first.trim()))?;

        let mut text = first.clone();
        // "220-" opens a block that "220 " closes.
        if first.as_bytes().get(3) == Some(&b'-') {
            let terminator = format!("{code} ");
            loop {
                let line = self.read_line().await?;
                let done = line.starts_with(&terminator);
                text.push_str(&line);
                if done {
                    break;
                }
            }
        }

        Ok(Reply { code, text })
    }

    async fn read_line(&mut self) -> Result<String> {
        let mut line = String::new();
        let read = tokio::time::timeout(COMMAND_TIMEOUT, self.control.read_line(&mut line))
            .await
            .context("timed out waiting for an FTP reply")?
            .context("reading an FTP reply")?;
        if read == 0 {
            bail!("the printer closed the FTP control connection");
        }
        Ok(line)
    }
}

struct Reply {
    code: u16,
    text: String,
}

/// The firmware drops data connections without a TLS `close_notify`.
/// That is exactly what `UnexpectedEof` means, and at the end of a
/// transfer it is not a failure.
fn tolerate_missing_close_notify<T: Default>(e: std::io::Error) -> std::io::Result<T> {
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        Ok(T::default())
    } else {
        Err(e)
    }
}

fn first_word(line: &str) -> &str {
    line.split_whitespace().next().unwrap_or(line)
}

/// `227 Entering Passive Mode (10,224,39,51,207,90)` -> 207*256+90.
fn parse_pasv_port(text: &str) -> Option<u16> {
    let inside = text.split('(').nth(1)?.split(')').next()?;
    let numbers: Vec<u16> = inside
        .split(',')
        .map(|n| n.trim().parse::<u16>())
        .collect::<Result<_, _>>()
        .ok()?;
    if numbers.len() != 6 {
        return None;
    }
    Some(numbers[4].checked_mul(256)?.checked_add(numbers[5])?)
}

/// One line of a Unix-style `LIST`:
///
/// ```text
/// -rw-rw-rw-   1 root  root   14680064 Jan 01 09:12 bracket.3mf
/// drwxrwxrwx   2 root  root          0 Jan 01 09:00 cache
/// ```
///
/// Names containing spaces survive because the split is limited to the
/// eight fixed columns; anything after them is the name.
fn parse_list_line(line: &str) -> Option<Entry> {
    let line = line.trim_end_matches(['\r', '\n']);

    // The eight fixed columns, taken one at a time so that the ninth —
    // the name — keeps any spaces it contains.
    let mut rest = line;
    let mut fields = Vec::with_capacity(8);
    for _ in 0..8 {
        rest = rest.trim_start();
        let end = rest.find(char::is_whitespace)?;
        fields.push(&rest[..end]);
        rest = &rest[end..];
    }
    let name = rest.trim();

    if name.is_empty() || name == "." || name == ".." {
        return None;
    }

    Some(Entry {
        name: name.to_owned(),
        size: fields[4].parse().ok()?,
        directory: fields[0].starts_with('d'),
        modified: Some(format!("{} {} {}", fields[5], fields[6], fields[7])),
    })
}

// ---------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------

/// One `ClientConfig` for the whole process.
///
/// Not an optimisation: rustls keeps the client session store inside
/// the config, and the printers' FTP server insists that a data
/// connection resume the control connection's session. Sharing the
/// config is what makes that possible.
fn shared_tls_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let config = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(crate::bambu::NoCertVerifier))
                .with_no_client_auth();
            Arc::new(config)
        })
        .clone()
}

fn server_name(host: &str) -> Result<rustls::pki_types::ServerName<'static>> {
    rustls::pki_types::ServerName::try_from(host.to_owned())
        .with_context(|| format!("\"{host}\" is not a usable TLS server name"))
}

// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// End-to-end against a real machine. Ignored by default — it needs
    /// a printer on the other end of the workshop Wi-Fi, so it only runs
    /// on the Pi:
    ///
    /// ```bash
    /// FTPS_HOST=192.168.10.95 FTPS_CODE=xxxxxxxx \
    ///   cargo test --release -- --ignored --nocapture ftps_live
    /// ```
    ///
    /// It writes a small file to the SD card, checks its size, and
    /// deletes it again. Nothing is printed and nothing is left behind.
    #[tokio::test]
    #[ignore = "needs a printer"]
    async fn ftps_live() {
        let host = std::env::var("FTPS_HOST").expect("set FTPS_HOST");
        let code = std::env::var("FTPS_CODE").expect("set FTPS_CODE");

        rustls::crypto::ring::default_provider().install_default().ok();

        let mut ftp = Ftps::connect(&host, &code).await.expect("connect and log in");

        let before = ftp.list("").await.expect("LIST the card root");
        println!("card holds {} entries", before.len());
        for entry in &before {
            println!("  {:>10}  {}{}", entry.size, entry.name, if entry.directory { "/" } else { "" });
        }

        let name = "scipla3d-selftest.txt";
        let payload = b"scipla3d ftps self test\n".repeat(64);
        ftp.store(name, &mut payload.as_slice()).await.expect("STOR");

        let size = ftp.size(name).await.expect("SIZE");
        assert_eq!(size, Some(payload.len() as u64), "the card has the wrong length");

        let after = ftp.list("").await.expect("LIST again");
        assert!(after.iter().any(|e| e.name == name), "the file is not in the listing");

        ftp.delete(name).await.expect("DELE");
        let gone = ftp.list("").await.expect("LIST after delete");
        assert!(!gone.iter().any(|e| e.name == name), "the file is still there");

        ftp.quit().await;
        println!("upload, size, listing and delete all worked");
    }

    #[test]
    fn pasv_ports_come_out_of_the_last_two_numbers() {
        assert_eq!(
            parse_pasv_port("227 Entering Passive Mode (10,224,39,51,207,90).\r\n"),
            Some(207 * 256 + 90)
        );
        assert_eq!(parse_pasv_port("227 no parentheses here"), None);
        assert_eq!(parse_pasv_port("227 (1,2,3,4,5)"), None);
    }

    #[test]
    fn list_lines_split_into_entries() {
        let file = parse_list_line(
            "-rw-rw-rw-   1 root root 14680064 Jan 01 09:12 bracket.3mf",
        )
        .unwrap();
        assert_eq!(file.name, "bracket.3mf");
        assert_eq!(file.size, 14_680_064);
        assert!(!file.directory);

        let dir = parse_list_line("drwxrwxrwx   2 root root 0 Jan 01 09:00 cache").unwrap();
        assert!(dir.directory);

        // A name with spaces keeps them.
        let spaced =
            parse_list_line("-rw-rw-rw- 1 root root 12 Jan 01 09:12 two plates.3mf").unwrap();
        assert_eq!(spaced.name, "two plates.3mf");

        assert!(parse_list_line("").is_none());
        assert!(parse_list_line("total 4").is_none());
    }
}
