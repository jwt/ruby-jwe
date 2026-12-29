# Changelog

## [1.1.3](https://github.com/jwt/ruby-jwe/compare/v1.1.2...v1.1.3) (2026-12-29)


### Fixes and enhancements

* Compare the AES-CBC-HMAC tag in constant time (GHSA-v9c6-w32h-97vw) ([@anakinj](https://github.com/anakinj)) ([dd2c68f](https://github.com/jwt/ruby-jwe/commit/dd2c68fd804094dcac6df8f28c06303a0b72beec))
* Eliminate padding-dependent exception timing channel in RSA1_5 decryption (GHSA-3qfq-vgc6-2rw3) ([@anakinj](https://github.com/anakinj)) ([93f465e](https://github.com/jwt/ruby-jwe/commit/93f465e2961e48f6b27dd259abe6651a43134418))
* Feed compressed DEF data in bounded input chunks during decompression (GHSA-99j4-8mm4-7qwp) ([@anakinj](https://github.com/anakinj)) ([0f705aa](https://github.com/jwt/ruby-jwe/commit/0f705aa5be333bf778304959fe1fc48d68346b25))
* Validate exact CEK byte length in AES-GCM and fix dir README example ([#54](https://github.com/jwt/ruby-jwe/issues/54)) ([@anakinj](https://github.com/anakinj)) ([825fb53](https://github.com/jwt/ruby-jwe/commit/825fb53c81d257d1298523bba1337036764aebc2)), refs [#12](https://github.com/jwt/ruby-jwe/issues/12)
* Validate key compatibility with algorithm before invoking key methods (GHSA-pqqg-j5mq-jqjp) ([@anakinj](https://github.com/anakinj)) ([1fa872b](https://github.com/jwt/ruby-jwe/commit/1fa872bd12ef0e2a87bb823297dcb8e573ee84a1))

## [v1.1.2](https://github.com/jwt/ruby-jwe/tree/v1.1.2) (2026-11-26)

[Full Changelog](https://github.com/jwt/ruby-jwe/compare/v1.1.1...v1.1.2)

**Fixes and enhancements:**

- Use implicit rejection for RSA1_5 CEK decryption to prevent a PKCS#1 v1.5 padding oracle (GHSA-9hgp-rr8g-x7cq)
- Limit DEF decompressed content to 1 MiB to prevent decompression bombs (GHSA-qwvx-w3vv-2r28)

## [v1.1.1](https://github.com/jwt/ruby-jwe/tree/v1.1.1) (2025-08-07)

[Full Changelog](https://github.com/jwt/ruby-jwe/compare/v1.1.0...v1.1.1)

**Fixes and enhancements:**

- Fix tag length checking for AES-GCM (CVE-2025-54887)

## [v1.1.0](https://github.com/jwt/ruby-jwe/tree/v1.1.0) (2025-07-22)

[Full Changelog](https://github.com/jwt/ruby-jwe/compare/v1.0.0...v1.1.0)

**Features:**

- Add RsaOaep256 algorithm (https://github.com/jwt/ruby-jwe/pull/31)

## [v1.0.0](https://github.com/jwt/ruby-jwe/tree/v1.0.0) (2025-02-16)

[Full Changelog](https://github.com/jwt/ruby-jwe/compare/v0.4.0...v1.0.0)

**Features:**

- Support Ruby 3.4 (https://github.com/jwt/ruby-jwe/pull/26)
- Drop support for Ruby versions prior to 2.5 (https://github.com/jwt/ruby-jwe/pull/27)

**Fixes and enhancements:**

- Refreshed codebase (CI and linter fixes) (https://github.com/jwt/ruby-jwe/pull/27, https://github.com/jwt/ruby-jwe/pull/28)
