#![cfg(all(feature = "unstable", not(feature = "fips")))]

use data_encoding::BASE64;
use oxish_aws_lc::DEFAULT_PROVIDER;
use proto::{SshPrivateKey, auth::AuthorizedKey, named::PublicKeyAlgorithm};

mod ml_dsa_44_ed25519 {
    use proto::SshMlDsa44Ed25519Key;

    use super::*;

    #[test]
    fn known_answer() {
        let mut pkcs8 = SshMlDsa44Ed25519Key::PKCS8_PREFIX.to_vec();
        pkcs8.extend_from_slice(&BASE64.decode(SEEDS.as_bytes()).unwrap());
        let key = DEFAULT_PROVIDER.signing_key_from_pkcs8(&pkcs8).unwrap();
        assert_eq!(key.algorithm(), PublicKeyAlgorithm::MlDsa44Ed25519);

        let public_key = BASE64.decode(PUBLIC_KEY.as_bytes()).unwrap();
        assert_eq!(key.public_key(), public_key);

        let verifier = DEFAULT_PROVIDER
            .verifying_key(&public_key, &PublicKeyAlgorithm::MlDsa44Ed25519)
            .unwrap();
        let signature = BASE64.decode(SIGNATURE.as_bytes()).unwrap();
        verifier.verify(MESSAGE, &signature).unwrap();

        let mut modified = signature.clone();
        modified[0] ^= 1;
        assert!(verifier.verify(MESSAGE, &modified).is_err());

        let mut modified = signature.clone();
        let last = modified.len() - 1;
        modified[last] ^= 1;
        assert!(verifier.verify(MESSAGE, &modified).is_err());

        assert!(verifier.verify(b"another message", &signature).is_err());
    }

    #[test]
    fn openssh_authorized_key() {
        let key = AuthorizedKey::from_str(OPENSSH_PUBLIC_KEY, DEFAULT_PROVIDER).unwrap();
        assert_eq!(*key.algorithm(), PublicKeyAlgorithm::MlDsa44Ed25519);
    }

    #[test]
    fn sign_and_verify() {
        let (key, pkcs8) = DEFAULT_PROVIDER
            .generate_signing_key(&PublicKeyAlgorithm::MlDsa44Ed25519)
            .unwrap();
        let reloaded = DEFAULT_PROVIDER.signing_key_from_pkcs8(&pkcs8).unwrap();
        assert_eq!(key.public_key(), reloaded.public_key());

        let signature = key.sign(MESSAGE);
        assert_eq!(signature.len(), 2420 + 64);

        let verifier = DEFAULT_PROVIDER
            .verifying_key(key.public_key(), &PublicKeyAlgorithm::MlDsa44Ed25519)
            .unwrap();
        verifier.verify(MESSAGE, &signature).unwrap();
        assert!(verifier.verify(b"another message", &signature).is_err());
    }

    // From OpenSSH's regress/unittests/crypto/testdata/draft-ietf-lamps-pq-composite-sigs.json
    const MESSAGE: &[u8] = b"The quick brown fox jumps over the lazy dog.";

    const SEEDS: &str = "\
    AdjfWRUtikTjmiXmd17xigBEsg5YwsQ0asN8J9FSF2xb6mwkVGF7+0hHnrixO3EamBFrc/fsrDD68d2bT6F9aA==";

    const PUBLIC_KEY: &str = "\
    FlplaQIgVuYEA04nN9VXyMWK4XDhRhnaGaWO6FqoCtiDr5rL89omEFSIf811XxbbHpKBJzROqBqKfbPgsrMRZjBd\
    HeRn5Oi4pK7bshdjBkXm7yCqPfMC50PkzKI5CFTsw13ikA4UmJuBupSxXDzhEchHLCybpQPBdr++Tr4NKh0cEaDi\
    9GFlDdzLsDP/1d9Dh1N57rHOCPLi/7tjmqPYrCzFspEADbBkKBfwNgPRajzMl8FnQB8qQfMzK5tiO6jKEb+fd0C5\
    UhwOYe4NXLazpqGtsV82Z0IC1DrQvHXNvePyHT/hOASYQQKM7D8MUSs954UFZPYFqvQrh1JyRl+87cFioQGOjfn3\
    tt2uhYpMqzyRyeaywjwq8tyJC4ZAGuTTfDqXr76QdvTB4lKX42llgyIIdBwc4DBjugWYEiVR/PxGmzwyIBSM9PgX\
    PAW+ijfEkyqayX0cPQRFaqi6JKxhg0iWADGTssEK8ofZwz4N711co7LRNSqfcRFb+QT9v3aAQS/VZsxyTybLHLpA\
    CDsq9qDCctewHEKZpVazOFRkTZlTIsp/YBd9avMTFWIgaxRjnuKiaLpMek0Hlx9BdvSQM9b7zFlIMGw11HBBtg/R\
    22UfK+x2zNqSZeS3ZN6fylfum2YAm7IrNzn4car8g64DfQ6AMZHePK4eql5d5n8iShRAFTRg8jGv6pkaQBM1OaPc\
    WMba1eDicN5pyCaYgwrhYy2yVN3uTOF4/Z1pxZ8XQ3Dx6zkA79f4P7dNhjGdYnlBH1wAnwTdGeP4epk3aF3jR/JJ\
    jRx0MxevLEYKN3DrSE580KWTmGEMM9UQcPz9sJ/+VgNkgRKGRXhw001q8vAzEhriL8mFnZhBaCNvGTbckPTH4ri3\
    qWHbiDpztzjqKg7/bmZflQ7N7y3eX8wWSZ0g0Yh9KDJqwsIc7maoD20LxQRCr2dQZJ8mNOjsr+NonCDPBA4usp9i\
    16WU1bBwRb81p+K6MWrax+wG+m2eBn/n/tkXBYYy1r0fBfiTizFQY6bna0HSzXqHkwwmDYc20ZGo77JE4bBlagKF\
    Q12W74bSe7HwP28DxtvWKW56Is6lMuqZVkg8GQMW4Iz3hX9SKBe6/tw06PegPDbp/RfFAxzq9vcb5FU9kshMdnvT\
    AY6I7OjgVGR8FXN4iZARzU5+BBQa4QblkxDUyiPLSjSSAX3oKkWmu9S9LxmrhsHgd2KOqbZL19EoZrx+eQyseaLj\
    DuF569Da6V133Nqej46CPTZNp6ojwNSAjPY2ai1D0hZ8GQpTaeTRRiVcFUps4UHRCsUbBSTC5RJLVoGqj0eORAhi\
    b4xp7DGlKf7s1j88ZH1OgOw/rIbFMsyKSQsKKmI22Bo3FW2iVL/SoPGOKDupMQJvolkieVqK0DjUxsfDLf/VpkrM\
    6fH3FIiw6Dz7vSz3CfUIQ0gDfQi/w08WWCP706VHeDwX1rscAvn2Cc6/q3TbP9bMYoEvS04p5LPGeHtvX/PVyfv9\
    JNqAbrRVmtuTAd1rQhiPNHK5JH5feweblxNOsluNH5iJ2tH70R/3LcbL6jiHS9DfoxzHPnX3arWpVF1ZZ4aZiveP\
    AOX8B9J7zbxdhhdU1eUNFt+sEuGyA6VsTsHf8fZeXpbPwy1OBRMmNiJ3wG+VQC7guTMjnhs7kljuWlhZ1MlsnGro\
    X7y51x2l78r3ntwiXkpyfpOBiDezTHPu8kYMNkLaZWeo4bygR04SD75GmjwkYGAXKSvL2XMqT8iCO8wQRrKneIeB\
    gmQKojolj5EQlQIYptCzHjq0kVVout5a";

    const SIGNATURE: &str = "\
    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";

    // From OpenSSH's regress/unittests/sshkey/testdata/mldsa44_ed25519_1.pub
    const OPENSSH_PUBLIC_KEY: &str = "ssh-mldsa44-ed25519 \
    AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVA5vnf402KSS7+u01Wy0CDdPz5VPz6f5ZiaMjw//F+fA/4KTsZuNZH\
    hYpCEsN4LHoiOfqMKVurC9OwvGSttaW8rTYQXXeibA2/r+b4aI61FRpX8fBq69l/nAfG6AHYpgTEczrEuOsfvTqq\
    xvOCmTjcLQlUzGAmmEAKxC5hkoqThlYpPDy1mBpWKZaQhU0faGfRiuHnWDiCDnFTmRFyRmj+z60pAY6/8ruggW29\
    4qFdNrpMtYYsiWXl6mObMdvqci0USq9d6JEoI7UxGZt+a5neh0v8KPVdzd3c8rMp7ZB5MorS7QQiOS7qykYl/mFS\
    kPmvLJBTvg7JywrdQls0EErRX1o9Unm3ocIOJ111qOaWTO3WE8S0otCpL+WVVP5m/fNzFffGlD1cRdOKMQqu69pq\
    LcSfp3u1p//yEt7bmtu6FEpohwCHXal16uCGa6l+lLuhpgrPREGVnsuR6/btT4+3AFKP4JlxEXBofkmxIcG/3oQG\
    yI2yY6QJTkTFCbfmaFNH7/Z8qqrmz3npdEWwSCTK8ZiZKosqGt5DmHLg73ntSS8gmoqbSCcTajwdTATn08xedyKS\
    5yQEU2t8is4PM7xXMZeXWhmzBHouPsXY5Pe4VG+x9X9ScpczdTEZOHDBxiJsUk+MN/8hCg/VHUF7v1Z3BmTpvBJQ\
    l4Hl7rk/6N3AtYL9MQQ7q0tjXabpIYhQpe2USKZcqTkEbvSgegQmJSBXZqdHJCdJehRp6ZEGPIO0uDJJef1cUbNr\
    B6oVcIz7Ev0VmGIUjZslXpCJylZ3QQNIZltAmprqlGJAogsVWErSCVaFKVAjWSZM3BtbNcwx/RdVOhsNr1Hx6niL\
    Q8ZLk5dVqF8ZNeRCCh5xEkcoWGCQgD00BpJo9eP2GRTWS1ur7gcc5wmBlf2CATc+Tqms8+CkSNqQMqZ4rFYbFlK5\
    C9cbTEJ/l+GfcaXFQ6u8KFO0pJW/XC7U4eRVJxb7EA823Bnk8SmvcWQakfguY5rZL2o9LbfCKV6tNFLMsSwWKtlg\
    64k+zeVsbnaapR7jmP/mGYJxI0qXlhW1C0XLZwhvM3766bkjfdEqLdyu27IeyMNgXaf/0xp9UZXQwGg9Xz+c8a+E\
    DKt5HpL8IvRlEPFkw1zipicglT3mcsmoXWLa8UZh7DQbgqCtlsrDwz9XLkqhlwsj6pF00vS8kTDqtdcd9g/3kt8d\
    9chdGpWiA/mTx+gYS9LFG5wKW7PVYZyj1L0HN2X+Rce7O+FrJshMs4GGmezRb6G9ZY9nusdH1GMn/9S7a33U1LiB\
    p4XMM/vhj1aYWor3BBCstaJnED6A5aSDBg5nixTeAhvyKkYlgQgRMhvwthssmjSGt1lnOszuQjeBLSKdlcXPmr0a\
    pHGtSCYai8PL7zdEnk4DK6Ul6jL+hAWs5F0J2R32j1OCCUlbS3xziOpWKGxXPrEJ0+g0aF15cKfvPzJ8zchPPC5Q\
    cjFmSgXfh/3xNzN0ktGAfoU1ko5asfAJwqd8dN6KWoLh68VDnztQg2nGQtXlrRZK/emNaeIRJbF+6pVjzCwFnFJb\
    gXPqG1Yr0KwqOP0/guYO11QTszlNJi8WidtPa3NhB6JcXvpZUpWBYk1khEnX3KRGW5GVflOgWq4PYHG7GFUp26ia\
    KuoUg17qx7NMSJzq/UoLOYIu3oKMzuLZqc2f8PEy7ZXaeRrg07R1EfSL4dfpZ2eKy4ldxHPfqhYKExEC8UfMLgR1\
    YBzYpyB5OyRDMoRgxOu322bmeX6gYN3u5IrC1DIIuFSbih8v0+4KSYIfJ+TRjI18cCBC \
    MLDSA44-ED25519 test key #1";
}

mod ml_dsa_87_p384 {
    use proto::SshMlDsa87P384Key;

    use super::*;

    #[test]
    fn known_answer() {
        let mut pkcs8 = SshMlDsa87P384Key::PKCS8_PREFIX.to_vec();
        pkcs8.extend_from_slice(&BASE64.decode(PRIVATE_KEY.as_bytes()).unwrap());
        let key = DEFAULT_PROVIDER.signing_key_from_pkcs8(&pkcs8).unwrap();
        assert_eq!(key.algorithm(), PublicKeyAlgorithm::MlDsa87P384);

        let public_key = BASE64.decode(PUBLIC_KEY.as_bytes()).unwrap();
        assert_eq!(key.public_key(), public_key);

        let verifier = DEFAULT_PROVIDER
            .verifying_key(&public_key, &PublicKeyAlgorithm::MlDsa87P384)
            .unwrap();
        let signature = BASE64.decode(SIGNATURE.as_bytes()).unwrap();
        verifier.verify(MESSAGE, &signature).unwrap();

        let mut modified = signature.clone();
        modified[0] ^= 1;
        assert!(verifier.verify(MESSAGE, &modified).is_err());

        let mut modified = signature.clone();
        let last = modified.len() - 1;
        modified[last] ^= 1;
        assert!(verifier.verify(MESSAGE, &modified).is_err());

        assert!(verifier.verify(b"another message", &signature).is_err());
    }

    #[test]
    fn draft_example_key() {
        // The seed and the P-384 scalar from the appendix of draft-ietf-sshm-composite-sigs-01
        let seeds = data_encoding::HEXLOWER
        .decode(b"6892e5d6802b31b0f8e2f1ff554184aa0f2c54688da7596c12c555617e7c8e5495374a69aad621a53534d711fc4c394ba4303529982091bfd21ac46a4892a2e34da5e4378a0c3851da644e19be64e6d2")
        .unwrap();
        let (seed, scalar) = seeds.split_at(32);

        let mut pkcs8 = SshMlDsa87P384Key::PKCS8_PREFIX.to_vec();
        pkcs8.extend_from_slice(seed);
        pkcs8.extend_from_slice(SshMlDsa87P384Key::PKCS8_MIDDLE);
        pkcs8.extend_from_slice(scalar);
        pkcs8.extend_from_slice(SshMlDsa87P384Key::PKCS8_SUFFIX);
        let key = DEFAULT_PROVIDER.signing_key_from_pkcs8(&pkcs8).unwrap();

        // The SSH encoding carries `Q` as a string after the ML-DSA-87 public key
        let (_, blob) = OPENSSH_PUBLIC_KEY.split_once(' ').unwrap();
        let blob = BASE64.decode(blob.as_bytes()).unwrap();
        let composite = &blob[4 + 16 + 4..];
        let (mldsa, q) = composite.split_at(2592);
        assert_eq!(&q[..4], &[0, 0, 0, 97]);
        assert_eq!(key.public_key(), [mldsa, &q[4..]].concat());

        let key = AuthorizedKey::from_str(OPENSSH_PUBLIC_KEY, DEFAULT_PROVIDER).unwrap();
        assert_eq!(*key.algorithm(), PublicKeyAlgorithm::MlDsa87P384);
    }

    #[test]
    fn sign_and_verify() {
        let (key, pkcs8) = DEFAULT_PROVIDER
            .generate_signing_key(&PublicKeyAlgorithm::MlDsa87P384)
            .unwrap();
        assert_eq!(pkcs8.len(), SshMlDsa87P384Key::PKCS8_PREFIX.len() + 96);
        let reloaded = DEFAULT_PROVIDER.signing_key_from_pkcs8(&pkcs8).unwrap();
        assert_eq!(key.public_key(), reloaded.public_key());
        SshPrivateKey::from_pkcs8(&pkcs8, &*key).unwrap();

        let signature = key.sign(MESSAGE);
        assert_eq!(signature.len(), 4627 + 96);

        let verifier = DEFAULT_PROVIDER
            .verifying_key(key.public_key(), &PublicKeyAlgorithm::MlDsa87P384)
            .unwrap();
        verifier.verify(MESSAGE, &signature).unwrap();
        assert!(verifier.verify(b"another message", &signature).is_err());
    }

    // From RFC 10073's test vectors for id-MLDSA87-ECDSA-P384-SHA512, with the ECDSA signature
    // converted from DER to the fixed-width `r || s` form
    const MESSAGE: &[u8] = b"The quick brown fox jumps over the lazy dog.";

    const PRIVATE_KEY: &str = "\
    yCBUZVCkA6UiJYJdYS8gXsRQEnbPGZbvvVQWeWE9UoMwPgIBAQQwSCmFoWj68Zr/KCGPh/W9yQwiv0/Sa0HIqKhY\
    dA0S5Nt4Kg+FjcZGjUJNK3aSxtGPoAcGBSuBBAAi";

    const PUBLIC_KEY: &str = "\
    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";

    const SIGNATURE: &str = "\
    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";

    // The example public key from the appendix of draft-ietf-sshm-composite-sigs-01
    const OPENSSH_PUBLIC_KEY: &str = "ssh-mldsa87-p384 \
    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\
    KvAwuPOZoEWyLWk=";
}
