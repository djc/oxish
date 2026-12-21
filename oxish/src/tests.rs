use core::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    env, fs, io,
    panic::resume_unwind,
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    sync::Once,
};

use anyhow::Context;
use proto::{
    Decoded, Encode, HostKeys, OpenSshKeyV1, ServerHostKey, SshPrivateKey,
    auth::{AuthorizedKey, KeyOptions},
    crypto::{CryptoProvider, Digest, KeySourceSide},
    key_exchange::Identities,
    named::{EncryptionAlgorithm, PublicKeyAlgorithm},
    pem_encode,
};
use tempfile::TempDir;
use tokio::{
    io::AsyncWriteExt,
    net::TcpListener,
    process::{Child, Command},
    sync::OnceCell,
    task::JoinHandle,
    time::timeout,
};
use zeroize::Zeroizing;

use crate::{
    Config, SessionState, SideState, UserStore, Username,
    authentication::{SingleUser, User},
    server::Server,
};

/// Check our generated OpenSSH private key accepted by `ssh-keygen -y -f`
#[tokio::test]
async fn openssh_keygen_agrees() {
    let providers = [
        #[cfg(any(feature = "aws-lc", feature = "aws-lc-fips"))]
        aws_lc::DEFAULT_PROVIDER,
        #[cfg(feature = "graviola")]
        graviola::DEFAULT_PROVIDER,
    ];

    for provider in providers {
        for (algorithm, name) in [
            (PublicKeyAlgorithm::Ed25519, "ssh-ed25519"),
            (PublicKeyAlgorithm::EcdsaSha2Nistp256, "ecdsa-sha2-nistp256"),
            (PublicKeyAlgorithm::EcdsaSha2Nistp384, "ecdsa-sha2-nistp384"),
        ] {
            let (key, pkcs8) = provider.generate_signing_key(&algorithm).unwrap();
            let pkcs8 = Zeroizing::new(pkcs8);
            let private = SshPrivateKey::from_pkcs8(&pkcs8, &*key).unwrap();
            let pem = pem_encode(
                "OPENSSH PRIVATE KEY",
                &OpenSshKeyV1::new([private])
                    .unwrap()
                    .to_bytes(provider)
                    .unwrap(),
            );

            let dir = TempDir::new().unwrap();
            let path = dir.path().join("key");
            fs::write(&path, pem.as_bytes()).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

            let output = Command::new("ssh-keygen")
                .arg("-y")
                .arg("-f")
                .arg(&path)
                .output()
                .await
                .context("failed to run ssh-keygen")
                .unwrap();
            assert!(
                output.status.success(),
                "ssh-keygen rejected our {name} key: {}",
                String::from_utf8_lossy(&output.stderr)
            );

            let stdout = String::from_utf8(output.stdout).unwrap();
            let mut fields = stdout.split_whitespace();
            assert_eq!(fields.next(), Some(name));
            let blob = data_encoding::BASE64
                .decode(fields.next().unwrap().as_bytes())
                .unwrap();
            assert!(
                blob.ends_with(key.public_key()),
                "ssh-keygen derived a different {name} public key"
            );
        }
    }
}

/// Exercise a full handshake and session against the aws-lc-rs provider
#[cfg(feature = "aws-lc")]
#[tokio::test]
async fn handshake_ecdsa_aws_lc() {
    handshake(
        aws_lc::DEFAULT_PROVIDER,
        PublicKeyAlgorithm::EcdsaSha2Nistp256,
    )
    .await
    .unwrap();
}

/// Exercise a full handshake and session against the graviola provider
#[cfg(feature = "graviola")]
#[tokio::test]
async fn handshake_ecdsa_graviola() {
    handshake(
        graviola::DEFAULT_PROVIDER,
        PublicKeyAlgorithm::EcdsaSha2Nistp256,
    )
    .await
    .unwrap();
}

/// Exercise an ecdsa-sha2-nistp384 host and client key against the aws-lc-rs provider
#[cfg(feature = "aws-lc")]
#[tokio::test]
async fn handshake_ecdsa_p384_aws_lc() {
    handshake(
        aws_lc::DEFAULT_PROVIDER,
        PublicKeyAlgorithm::EcdsaSha2Nistp384,
    )
    .await
    .unwrap();
}

/// Exercise an ecdsa-sha2-nistp384 host and client key against the graviola provider
#[cfg(feature = "graviola")]
#[tokio::test]
async fn handshake_ecdsa_p384_graviola() {
    handshake(
        graviola::DEFAULT_PROVIDER,
        PublicKeyAlgorithm::EcdsaSha2Nistp384,
    )
    .await
    .unwrap();
}

/// Exercise an ssh-ed25519 client key against the aws-lc-rs provider
#[cfg(feature = "aws-lc")]
#[tokio::test]
async fn handshake_ed25519_aws_lc() {
    handshake(aws_lc::DEFAULT_PROVIDER, PublicKeyAlgorithm::Ed25519)
        .await
        .unwrap();
}

/// Exercise an ssh-ed25519 client key against the graviola provider
#[cfg(feature = "graviola")]
#[tokio::test]
async fn handshake_ed25519_graviola() {
    handshake(graviola::DEFAULT_PROVIDER, PublicKeyAlgorithm::Ed25519)
        .await
        .unwrap();
}

/// Exercise the curve25519-sha256 key exchange against the aws-lc-rs provider
#[cfg(feature = "aws-lc")]
#[tokio::test]
async fn handshake_x25519_aws_lc() {
    handshake_x25519(aws_lc::DEFAULT_PROVIDER).await.unwrap();
}

/// Exercise the curve25519-sha256 key exchange against the graviola provider
#[cfg(feature = "graviola")]
#[tokio::test]
async fn handshake_x25519_graviola() {
    handshake_x25519(graviola::DEFAULT_PROVIDER).await.unwrap();
}

async fn handshake_x25519(provider: &'static dyn CryptoProvider) -> anyhow::Result<()> {
    subscribe();

    let (_key_dir, mut client, server) =
        setup(&PublicKeyAlgorithm::Ed25519, None, None, provider).await?;
    // Restrict the client to the non-PQ key exchange so the test fails if the
    // server no longer supports it.
    client.cmd.args(["-o", "KexAlgorithms=curve25519-sha256"]);

    let (_, stdout, stderr) = client
        .assert_run(COMMAND, Duration::from_secs(10), server)
        .await?;
    anyhow::ensure!(
        stderr.contains("kex: algorithm: curve25519-sha256"),
        "client did not negotiate curve25519-sha256"
    );

    // A non-post-quantum key exchange must surface a warning banner in the terminal
    anyhow::ensure!(
        stdout.contains(KX_WARNING_MARKER),
        "expected key exchange warning banner in session output:\n{stdout}"
    );
    Ok(())
}

#[cfg(feature = "graviola")]
#[tokio::test]
async fn no_spawn() {
    subscribe();

    let (_key_dir, client, server) = setup(
        &PublicKeyAlgorithm::Ed25519,
        None,
        Some(Config {
            #[cfg(debug_assertions)]
            spawn: false,
            ..Config::default()
        }),
        graviola::DEFAULT_PROVIDER,
    )
    .await
    .expect("failed to set up test");

    client
        .assert_run(
            COMMAND,
            // In the rekey scenario, keep the session open long enough for several rekeys before
            // the sentinel; it only arrives if the session survived them.
            Duration::from_secs(60),
            server,
        )
        .await
        .unwrap();
}

/// Check that a source address is refused after repeatedly failing to authenticate
#[cfg(feature = "graviola")]
#[tokio::test]
async fn penalties() {
    subscribe();

    let provider = graviola::DEFAULT_PROVIDER;
    let algorithm = PublicKeyAlgorithm::Ed25519;
    let (key_dir, users) = store(&algorithm, None, provider).await.unwrap();
    // A key that is not authorized for the user
    let (unauthorized_dir, _) = store(&algorithm, None, provider).await.unwrap();
    let (_, pkcs8) = provider.generate_signing_key(&algorithm).unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    // Authentication never succeeds here, so the session binary is not needed
    let server = Server::new(
        users,
        HostKeys::new([Zeroizing::new(pkcs8)].into_iter(), provider).unwrap(),
        PathBuf::new(),
        provider,
    )
    .unwrap();

    // Each failed authentication adds 5s of penalty time, which only becomes active once it
    // exceeds 15s; the connection that crosses that threshold is still served
    for _ in 0..4 {
        let mut client = CliClient::new(addr, &unauthorized_dir.path().join("key")).spawn();
        let (stream, peer) = listener.accept().await.unwrap();
        let error = server.accept(stream, peer).await.unwrap_err();
        assert_eq!(error.to_string(), "authentication failed");
        assert!(!client.wait().await.unwrap().success());
    }

    // Now the source address is refused, even for a client with an authorized key
    let mut client = CliClient::new(addr, &key_dir.path().join("key")).spawn();
    let (stream, peer) = listener.accept().await.unwrap();
    let error = server.accept(stream, peer).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "source address penalized (failed authentication)"
    );
    drop(server);
    assert!(!client.wait().await.unwrap().success());
}

/// Check that a `command` key option replaces the command the client asked to run
#[cfg(feature = "graviola")]
#[tokio::test]
async fn force_command() {
    subscribe();

    let (_key_dir, client, server) = setup(
        &PublicKeyAlgorithm::Ed25519,
        Some(r#"command="echo OXISH-FORCED-$((6*7))""#),
        None,
        graviola::DEFAULT_PROVIDER,
    )
    .await
    .expect("failed to set up test");

    // The arithmetic is only expanded when a shell runs the command, so the terminal echoing
    // the client's input back cannot satisfy these assertions.
    let (_, stdout, stderr) = client
        .run(COMMAND, Duration::from_secs(10), server)
        .await
        .unwrap();

    assert!(
        stdout.contains(FORCED),
        "forced command did not run.\n\
        --- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
    );
    assert!(
        !stdout.contains(OUTPUT),
        "client command ran despite the forced command.\n\
        --- stdout ---\n{stdout}",
    );
}

/// Check that a command passed to the client runs through an `exec` channel request
#[cfg(feature = "graviola")]
#[tokio::test]
async fn exec_command() {
    subscribe();

    let (_key_dir, mut client, server) = setup(
        &PublicKeyAlgorithm::Ed25519,
        None,
        None,
        graviola::DEFAULT_PROVIDER,
    )
    .await
    .expect("failed to set up test");

    // Nothing is written to stdin, so the output and the exit status can only come from the
    // command in the `exec` request.
    client.command = Some("echo OXISH-EXEC-$((6*7)); exit 7");
    let (status, stdout, stderr) = client
        .run(b"", Duration::from_secs(10), server)
        .await
        .unwrap();

    assert!(
        stdout.contains(EXEC),
        "command from exec request did not run.\n\
        --- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
    );
    assert_eq!(status.code(), Some(7), "--- stderr ---\n{stderr}");
}

/// Check that a `command` key option replaces the command from an `exec` channel request
#[cfg(feature = "graviola")]
#[tokio::test]
async fn force_command_exec() {
    subscribe();

    let (_key_dir, mut client, server) = setup(
        &PublicKeyAlgorithm::Ed25519,
        Some(r#"command="echo OXISH-FORCED-$((6*7)) ORIGINAL:$SSH_ORIGINAL_COMMAND""#),
        None,
        graviola::DEFAULT_PROVIDER,
    )
    .await
    .expect("failed to set up test");

    client.command = Some("echo OXISH-EXEC-$((6*7))");
    let (_, stdout, stderr) = client
        .run(b"", Duration::from_secs(10), server)
        .await
        .unwrap();

    assert!(
        stdout.contains(FORCED),
        "forced command did not run.\n\
        --- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
    );
    assert!(
        !stdout.contains(EXEC),
        "client command ran despite the forced command.\n\
        --- stdout ---\n{stdout}",
    );
    // The forced command gets the client's command verbatim, without running it
    assert!(
        stdout.contains("ORIGINAL:echo OXISH-EXEC-$((6*7))"),
        "forced command did not see the client's command.\n\
        --- stdout ---\n{stdout}",
    );
}

/// Exercise a client-initiated rekey against the graviola provider
#[cfg(feature = "graviola")]
#[tokio::test]
#[ignore = "slow"]
async fn rekey_graviola() {
    subscribe();
    let (_key_dir, mut client, server) = setup(
        &PublicKeyAlgorithm::Ed25519,
        None,
        None,
        graviola::DEFAULT_PROVIDER,
    )
    .await
    .expect("failed to set up test");

    // A short time-based rekey interval makes the client send a fresh SSH_MSG_KEXINIT every
    // couple of seconds, exercising client-initiated rekeying. A time trigger keeps the
    // session near-idle, avoiding the data volume a byte-based trigger would need.
    client.cmd.args(["-o", "RekeyLimit=default 1"]);

    let (status, _stdout, stderr) = client
        .assert_run(
            b"sleep 10\necho OXISH-$((6*7))\nexit\n",
            // In the rekey scenario, keep the session open long enough for several rekeys before
            // the sentinel; it only arrives if the session survived them.
            Duration::from_secs(30),
            server,
        )
        .await
        .unwrap();

    // The client logs "SSH2_MSG_KEXINIT received" once per key exchange the server answered,
    // but the matching "SSH2_MSG_NEWKEYS received" line only appears when a key exchange ran
    // to completion. One of each belongs to the initial handshake, so two or more completed
    // exchanges prove the server carried a client-initiated rekey through NEWKEYS.
    let started = stderr.matches("SSH2_MSG_KEXINIT received").count();
    let completed = stderr.matches("SSH2_MSG_NEWKEYS received").count();
    assert!(
        started >= 2 && completed >= 2,
        "expected at least one completed rekey, saw {started} started and {completed} completed \
             key exchange(s).\n\
             --- stderr ({stderr_len} bytes) ---\n{stderr}",
        stderr_len = stderr.len(),
    );

    // A protocol violation during a rekey (e.g. the server sending channel data between
    // KEXINIT and NEWKEYS) makes the client abort with a fatal error instead of tearing the
    // session down cleanly after `exit`, which surfaces as a non-zero exit status.
    assert!(
        status.success(),
        "client exited with {status}.\n\
             --- stderr ({stderr_len} bytes) ---\n{stderr}",
        stderr_len = stderr.len(),
    );
}

async fn handshake(
    provider: &'static dyn CryptoProvider,
    algorithm: PublicKeyAlgorithm<'_>,
) -> anyhow::Result<()> {
    subscribe();

    let (_key_dir, client, server) = setup(&algorithm, None, None, provider).await?;

    let (_, stdout, stderr) = client
        .assert_run(
            COMMAND,
            // In the rekey scenario, keep the session open long enough for several rekeys before
            // the sentinel; it only arrives if the session survived them.
            Duration::from_secs(10),
            server,
        )
        .await?;

    if stderr.contains("kex: algorithm: mlkem768x25519-sha256") {
        anyhow::ensure!(
            !stdout.contains(KX_WARNING_MARKER),
            "unexpected key exchange warning banner in session output:\n{stdout}"
        );
    }

    Ok(())
}

async fn setup(
    algorithm: &PublicKeyAlgorithm<'_>,
    options: Option<&str>,
    config: Option<Config>,
    provider: &'static dyn CryptoProvider,
) -> anyhow::Result<(TempDir, CliClient, JoinHandle<anyhow::Result<()>>)> {
    let (key_dir, store) = store(algorithm, options, provider).await?;
    let (_, pkcs8) = provider.generate_signing_key(algorithm)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let client = CliClient::new(addr, &key_dir.path().join("key"));

    let server = Server::new(
        store,
        HostKeys::new([Zeroizing::new(pkcs8)].into_iter(), provider)?,
        SESSION_BINARY
            .get_or_try_init(build_session_binary)
            .await
            .cloned()?,
        provider,
    )?;

    let server = match config {
        Some(config) => server.with_config(config),
        None => server,
    };

    // Start the server and serve exactly one connection
    let handle = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await?;
        stream.set_nodelay(true).ok();
        server.accept(stream, peer).await
    });

    Ok((key_dir, client, handle))
}

struct CliClient {
    addr: SocketAddr,
    cmd: Command,
    /// Command to run through an `exec` request, instead of starting a shell
    command: Option<&'static str>,
}

impl CliClient {
    fn new(addr: SocketAddr, key_path: &Path) -> Self {
        let mut cmd = Command::new("ssh");
        cmd.arg("-tt") // force PTY allocation even though our stdin is a pipe, not a terminal
            .args(["-F", "/dev/null"]) // ignore the invoking user's ssh_config
            .args(["-p", &addr.port().to_string()]) // port to connect to
            .arg("-i") // identity (private key) file to authenticate with
            .arg(key_path)
            .args(["-o", "StrictHostKeyChecking=no"]) // ignore the host key
            .args(["-o", "UserKnownHostsFile=/dev/null"])
            .args(["-o", "GlobalKnownHostsFile=/dev/null"]) // ignore system known hosts
            .args(["-o", "IdentitiesOnly=yes"]) // don't offer agent keys
            .args(["-o", "LogLevel=DEBUG3"]); // verbose client diagnostics, captured on stderr for failure triage

        Self {
            addr,
            cmd,
            command: None,
        }
    }

    /// Spawn the client in batch mode, without a command or input
    fn spawn(mut self) -> Child {
        self.cmd
            .args(["-o", "BatchMode=yes"])
            .arg(format!("{USER}@{}", self.addr.ip()))
            .arg("true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    }

    async fn assert_run(
        self,
        command: &[u8],
        wait_for: Duration,
        server: JoinHandle<anyhow::Result<()>>,
    ) -> anyhow::Result<(ExitStatus, String, String)> {
        let (status, stdout, stderr) = self.run(command, wait_for, server).await?;
        assert!(
            stdout.contains(OUTPUT),
            "expected command output {OUTPUT:?} in session output.\n\
            --- ssh exit status: {status} ---\n\
            --- stdout ({stdout_len} bytes) ---\n{stdout}\n\
            --- stderr ({stderr_len} bytes) ---\n{stderr}",
            stdout_len = stdout.len(),
            stderr_len = stderr.len(),
        );
        Ok((status, stdout, stderr))
    }

    async fn run(
        mut self,
        command: &[u8],
        wait_for: Duration,
        server: JoinHandle<anyhow::Result<()>>,
    ) -> anyhow::Result<(ExitStatus, String, String)> {
        let mut child = self
            .cmd
            .arg(format!("{USER}@{}", self.addr.ip()))
            .args(self.command)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;

        let mut stdin = child.stdin.take().unwrap();
        // A forced command can exit before reading stdin, so a broken pipe is not a failure
        match stdin.write_all(command).await {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
            Err(error) => return Err(error.into()),
        }
        drop(stdin); // close stdin so the session ends after `exit`

        let output = timeout(wait_for, child.wait_with_output()).await??;

        // The server task completes on its own once the ssh client tears down the connection:
        // cleanly (Ok) if the client sent a disconnect, or with Err if it just closed the socket.
        // The client process can be reaped a moment before the server observes that teardown, so
        // give the server a bounded window to finish rather than aborting it out from under that
        // race. Only a genuine hang — the server never noticing the disconnect — should fail the
        // test.
        match timeout(Duration::from_secs(10), server).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(error))) => println!("server task yielded {error:#}"),
            Ok(Err(err)) => resume_unwind(err.into_panic()),
            Err(_elapsed) => panic!("server still running after client disconnected"),
        };

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        Ok((output.status, stdout.into_owned(), stderr.into_owned()))
    }
}

#[cfg(feature = "aws-lc")]
#[tokio::test]
async fn host_keys_from_files_aws_lc() {
    host_keys_from_files(aws_lc::DEFAULT_PROVIDER)
        .await
        .unwrap();
}

#[cfg(feature = "graviola")]
#[tokio::test]
async fn host_keys_from_files_graviola() {
    host_keys_from_files(graviola::DEFAULT_PROVIDER)
        .await
        .unwrap();
}

async fn host_keys_from_files(provider: &'static dyn CryptoProvider) -> anyhow::Result<()> {
    let dir = TempDir::new()?;
    let mut paths = Vec::new();
    for key_type in ["ed25519", "ecdsa", "rsa"] {
        let path = dir.path().join(format!("ssh_host_{key_type}_key"));
        let status = Command::new("ssh-keygen")
            .arg("-q")
            .args(["-t", key_type])
            .args(["-N", ""])
            .args(["-C", "oxish-e2e"])
            .arg("-f")
            .arg(&path)
            .status()
            .await
            .context("failed to run ssh-keygen")?;
        assert!(status.success(), "ssh-keygen failed");
        paths.push(path);
    }

    let host_keys = HostKeys::from_files(paths.iter(), provider)?;
    let mut algorithms = Vec::new();
    for algorithm in host_keys.algorithms() {
        algorithms.push(algorithm);
    }

    assert_eq!(algorithms.len(), 2, "unexpected algorithms: {algorithms:?}");
    assert!(algorithms.contains(&PublicKeyAlgorithm::Ed25519));
    assert!(algorithms.contains(&PublicKeyAlgorithm::EcdsaSha2Nistp256));

    Ok(())
}

#[tokio::test]
async fn verify_keys() {
    let providers = [
        #[cfg(feature = "aws-lc")]
        aws_lc::DEFAULT_PROVIDER,
        #[cfg(feature = "graviola")]
        graviola::DEFAULT_PROVIDER,
    ];

    for signer in providers {
        for verifier in providers {
            let (signing_key, _) = signer
                .generate_signing_key(&PublicKeyAlgorithm::Ed25519)
                .expect("failed to generate signing key");

            let message = b"the quick brown fox";
            let signature = signing_key.sign(message);
            let verifying_key = verifier
                .verifying_key(signing_key.public_key(), &PublicKeyAlgorithm::Ed25519)
                .expect("failed to build verifying key");

            verifying_key
                .verify(message, &signature)
                .expect("valid signature should verify");

            verifying_key
                .verify(b"the quick brown cat", &signature)
                .expect_err("signature over a different message must not verify");
        }
    }
}

#[test]
fn session_state_round_trip() {
    use crate::DEFAULT_PROVIDER;
    let (key, pkcs8) = DEFAULT_PROVIDER
        .generate_signing_key(&PublicKeyAlgorithm::Ed25519)
        .expect("failed to generate signing key");
    let pkcs8 = Zeroizing::new(pkcs8);
    let host_key = ServerHostKey::from((&pkcs8, &*key));

    let state = SessionState {
        addr: SocketAddr::from(([192, 0, 2, 7], 22022)),
        identities: Identities {
            client: b"client-identity".to_vec(),
            server: b"server-identity".to_vec(),
        },
        post_quantum_kx: false,
        strict_kx: None,
        host_key,
        session_id: Digest::new(b"session-id"),
        read: SideState {
            source: KeySourceSide {
                algorithm: EncryptionAlgorithm::Aes128Gcm,
                initial_iv: vec![2; 12],
                encryption_key: vec![1; 16],
            },
            counter: 42,
            seq: 17,
        },
        write: SideState {
            source: KeySourceSide {
                algorithm: EncryptionAlgorithm::Aes128Gcm,
                initial_iv: vec![4; 12],
                encryption_key: vec![3; 16],
            },
            counter: 7,
            seq: 23,
        },
        read_buf: b"pipelined".to_vec(),
        options: KeyOptions {
            command: Some("/bin/true".to_owned()),
        },
    };

    let mut buf = Vec::new();
    state.encode(&mut buf);

    let Decoded {
        value: decoded,
        next,
    } = SessionState::decode(&buf, DEFAULT_PROVIDER).unwrap();
    assert!(next.is_empty());

    assert_eq!(decoded.addr, state.addr);
    assert_eq!(decoded.identities.client, state.identities.client);
    assert_eq!(decoded.identities.server, state.identities.server);
    assert_eq!(decoded.strict_kx.is_some(), state.strict_kx.is_some());
    assert_eq!(decoded.post_quantum_kx, state.post_quantum_kx);
    assert_eq!(decoded.session_id.as_ref(), state.session_id.as_ref());
    assert_eq!(decoded.read_buf, state.read_buf);
    assert_eq!(
        decoded.read.source.algorithm,
        EncryptionAlgorithm::Aes128Gcm
    );
    assert_eq!(decoded.read.source.encryption_key, [1; 16]);
    assert_eq!(decoded.read.source.initial_iv, [2; 12]);
    assert_eq!(
        decoded.write.source.algorithm,
        EncryptionAlgorithm::Aes128Gcm
    );
    assert_eq!(decoded.write.source.encryption_key, [3; 16]);
    assert_eq!(decoded.write.source.initial_iv, [4; 12]);
    assert_eq!(decoded.read.counter, 42);
    assert_eq!(decoded.read.seq, 17);
    assert_eq!(decoded.write.counter, 7);
    assert_eq!(decoded.write.seq, 23);
    assert_eq!(decoded.options.command.as_deref(), Some("/bin/true"));
}

async fn store(
    algorithm: &PublicKeyAlgorithm<'_>,
    options: Option<&str>,
    provider: &dyn CryptoProvider,
) -> anyhow::Result<(TempDir, Box<dyn UserStore>)> {
    let dir = TempDir::new()?;
    let key_path = dir.path().join("key");

    // Generate the client key; ssh-keygen writes the private key with 0600
    // permissions, which the ssh client requires.
    let status = Command::new("ssh-keygen")
        .arg("-q") // quiet: suppress the interactive progress output
        .args(match algorithm {
            PublicKeyAlgorithm::EcdsaSha2Nistp256 => &["-t", "ecdsa", "-b", "256"],
            PublicKeyAlgorithm::EcdsaSha2Nistp384 => &["-t", "ecdsa", "-b", "384"],
            PublicKeyAlgorithm::Ed25519 => &["-t", "ed25519"][..],
            _ => panic!("unsupported key type for ssh-keygen: {algorithm:?}"),
        }) // key type (and size, where applicable)
        .args(["-N", ""]) // empty passphrase, so the private key is not encrypted
        .args(["-C", "oxish-e2e"]) // key comment
        .arg("-f") // output file for the private key (public key gets a .pub suffix)
        .arg(&key_path)
        .status()
        .await
        .context("failed to run ssh-keygen")?;
    assert!(status.success(), "ssh-keygen failed");

    let authorized_key = fs::read_to_string(key_path.with_extension("pub"))?;
    let authorized_key = match options {
        Some(options) => format!("{options} {authorized_key}"),
        None => authorized_key,
    };

    let key = AuthorizedKey::from_str(&authorized_key, provider)
        .ok_or_else(|| anyhow::anyhow!("failed to parse generated public key"))?;

    let user = User {
        name: Username::try_from(USER.to_string())?,
        id: 1000,
        gid: 1000,
        home_dir: PathBuf::from("/var/empty"),
        shell: PathBuf::from("/bin/sh"),
    };

    Ok((dir, Box::new(SingleUser::with_keys(user, vec![key]))))
}

static SESSION_BINARY: OnceCell<PathBuf> = OnceCell::const_new();

/// Build and locate the `oxish-session` binary
///
/// `cargo test` only builds the crate's binaries as test harnesses, so build the real
/// binary here (a no-op when fresh). Unit tests run from `target/<profile>/deps/` (or
/// `target/<profile>/build/<package>/<hash>/out/` with Cargo's newer build directory layout),
/// while cargo places the binary in `target/<profile>/`.
async fn build_session_binary() -> anyhow::Result<PathBuf> {
    let exe = env::current_exe()?;
    // TODO: simplify for new build directory layout once MSRV hits 1.100
    let Some(profile_dir) = exe
        .ancestors()
        .find(|dir| {
            dir.file_name()
                .is_some_and(|name| name == "deps" || name == "build")
        })
        .and_then(Path::parent)
    else {
        anyhow::bail!("no profile directory found for `{}`", exe.display());
    };

    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(cargo);
    command.args(["build", "-q", "-p", "oxish", "--bin", "oxish-session"]);
    command
        .arg("--target-dir")
        .arg(profile_dir.parent().unwrap());
    if profile_dir
        .file_name()
        .is_some_and(|name| name == "release")
    {
        command.arg("--release");
    }

    let status = command.status().await?;
    assert!(status.success(), "failed to build oxish-session");

    let bin = profile_dir.join("oxish-session");
    assert!(
        bin.is_file(),
        "oxish-session binary not found at `{}`",
        bin.display(),
    );
    Ok(bin)
}

fn subscribe() {
    static INSTALL_TRACING_SUBSCRIBER: Once = Once::new();
    INSTALL_TRACING_SUBSCRIBER.call_once(|| {
        let subscriber = tracing_subscriber::FmtSubscriber::builder()
            .with_env_filter(tracing_subscriber::EnvFilter::new("debug"))
            .with_test_writer()
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
    });
}

const USER: &str = "oxish-e2e";
const COMMAND: &[u8] = b"echo OXISH-$((6*7))\nexit\n";
const OUTPUT: &str = "OXISH-42";
const FORCED: &str = "OXISH-FORCED-42";
const EXEC: &str = "OXISH-EXEC-42";
const KX_WARNING_MARKER: &str = "post-quantum secure";
