#![cfg(all(feature = "unstable", not(feature = "fips")))]

use data_encoding::BASE64;
use oxish_aws_lc::DEFAULT_PROVIDER;
use proto::{SshMlDsa44Ed25519Key, auth::AuthorizedKey, named::PublicKeyAlgorithm};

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
