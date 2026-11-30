# Changelog

## [0.5.0](https://github.com/afluem/smtpcheck/compare/v0.4.1...v0.5.0) (2026-11-30)


### ⚠ BREAKING CHANGES

* move the module to github.com/afluem/smtpcheck

### Added

* move the module to github.com/afluem/smtpcheck ([f16f097](https://github.com/afluem/smtpcheck/commit/f16f097804861e7ad4ceba3dc58234fe53d78976))

## [0.4.1](https://github.com/afluem/smtpcheck/compare/v0.4.0...v0.4.1) (2026-11-30)


### Fixed

* point release, install and docs links at the afluem owner ([c26a8e6](https://github.com/afluem/smtpcheck/commit/c26a8e67d3b08d6fa4df33d069133411474a303d))

## [0.4.0](https://github.com/afluem/smtpcheck/compare/v0.3.0...v0.4.0) (2026-11-30)


### Added

* serve mcp revision 2026-07-28 alongside the initialize revisions ([1f3102f](https://github.com/afluem/smtpcheck/commit/1f3102f37bd34483ccbcf96ddde3c14c2aa1e976))


### Fixed

* smtp conformance, sha-1 tls servers, docs links and mcp limits ([387fdbc](https://github.com/afluem/smtpcheck/commit/387fdbc8bd9396ddeb92c6e06a4c60a5088b8e26))

## [0.3.0](https://github.com/ehloguild/smtpcheck/compare/v0.2.0...v0.3.0) (2026-11-29)


### Added

* serve probes to ai agents as a local mcp server ([0c1e42b](https://github.com/ehloguild/smtpcheck/commit/0c1e42bbb311a53f95307155fdb5fda1d44aa3e4))


### Fixed

* **mcp:** send no response to a probe canceled before its report ([5b9dcb1](https://github.com/ehloguild/smtpcheck/commit/5b9dcb1606238bb3fa4f40453beb4b3ee902b073))
* report legacy tls servers and harden the mcp server and cli ([eade383](https://github.com/ehloguild/smtpcheck/commit/eade383896c47e1c7dbfc7608d71f28a51a42038))
* report legacy tls servers and harden the mcp server and cli ([1736e06](https://github.com/ehloguild/smtpcheck/commit/1736e060317f1010cb7f0029f1b04c8ac3ec93e1))

## [0.2.0](https://github.com/ehloguild/smtpcheck/compare/v0.1.0...v0.2.0) (2026-11-28)


### Added

* **cli:** show the stage a probe is waiting for ([ee316b4](https://github.com/ehloguild/smtpcheck/commit/ee316b4fc6f3ec24f58062b7e216b8c84964f426))


### Fixed

* **install:** print the exact command to add the install dir to PATH ([6126edd](https://github.com/ehloguild/smtpcheck/commit/6126edd59b6c14e40fc5fb47208e2d2f306e97b9))
* **packages:** publish linux packages under stable names ([6ead78c](https://github.com/ehloguild/smtpcheck/commit/6ead78caa7d7840992a696410d61bd515a43f3eb))

## Changelog

Every release of smtpcheck, newest first. release-please writes this file from the commit titles. Until 1.0, a release can change the Go API, the JSON format and the finding codes; such a change is listed as breaking, with what to do.
