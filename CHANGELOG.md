# Changelog

## [0.6.0](https://github.com/pdeslaur/caddy-pocketid/compare/v0.5.3...v0.6.0) (2026-12-31)


### Features

* forward the ID token, and ask for more scopes ([#49](https://github.com/pdeslaur/caddy-pocketid/issues/49)) ([1af4549](https://github.com/pdeslaur/caddy-pocketid/commit/1af454902828fb000a899f47ba7f8d66a221b0ec))

## [0.5.3](https://github.com/pdeslaur/caddy-pocketid/compare/v0.5.2...v0.5.3) (2026-12-30)


### Bug Fixes

* keep the refresh token while PocketID can't be reached ([#39](https://github.com/pdeslaur/caddy-pocketid/issues/39)) ([febe096](https://github.com/pdeslaur/caddy-pocketid/commit/febe096d686ebcc301114301e48874cabc089273))

## [0.5.2](https://github.com/pdeslaur/caddy-pocketid/compare/v0.5.1...v0.5.2) (2026-12-18)


### Bug Fixes

* **bearer:** ask clients for offline_access ([#42](https://github.com/pdeslaur/caddy-pocketid/issues/42)) ([0dc3d04](https://github.com/pdeslaur/caddy-pocketid/commit/0dc3d04f059d1cc8b7e72b30e040ed17355acd45))

## [0.5.1](https://github.com/pdeslaur/caddy-pocketid/compare/v0.5.0...v0.5.1) (2026-12-12)


### Bug Fixes

* keep the post-login redirect on the same site ([#35](https://github.com/pdeslaur/caddy-pocketid/issues/35)) ([84e7ee9](https://github.com/pdeslaur/caddy-pocketid/commit/84e7ee9ebfa12f5c55e54968d15f0f3e7f0489d2))

## [0.5.0](https://github.com/pdeslaur/caddy-pocketid/compare/v0.4.1...v0.5.0) (2026-12-12)


### Features

* add pocketid_bearer for clients sending access tokens ([#33](https://github.com/pdeslaur/caddy-pocketid/issues/33)) ([b14469b](https://github.com/pdeslaur/caddy-pocketid/commit/b14469be82ad7f724914753fdc2107b424950f14))

## [0.4.1](https://github.com/pdeslaur/caddy-pocketid/compare/v0.4.0...v0.4.1) (2026-12-12)


### Bug Fixes

* **deps:** drop go-jose v3 and update golang.org/x/net ([#30](https://github.com/pdeslaur/caddy-pocketid/issues/30)) ([aba0e6b](https://github.com/pdeslaur/caddy-pocketid/commit/aba0e6b497e779a2ef659f38b0e0bf7b639f0110))

## [0.4.0](https://github.com/pdeslaur/caddy-pocketid/compare/v0.3.0...v0.4.0) (2026-11-27)


### Features

* sign users out with logout_path ([#23](https://github.com/pdeslaur/caddy-pocketid/issues/23)) ([0ef690f](https://github.com/pdeslaur/caddy-pocketid/commit/0ef690f317e7c7920d199bb84e64a1e1ae2f32b3))

## [0.3.0](https://github.com/pdeslaur/caddy-pocketid/compare/v0.2.0...v0.3.0) (2026-11-18)


### Features

* renew expired sessions with refresh tokens ([#6](https://github.com/pdeslaur/caddy-pocketid/issues/6)) ([12f4994](https://github.com/pdeslaur/caddy-pocketid/commit/12f49949efdac0721926343323301b2fe03d45c8))

## [0.2.0](https://github.com/pdeslaur/caddy-pocketid/compare/v0.1.6...v0.2.0) (2026-11-14)


### Features

* authenticate the client with a JWT-SVID instead of a secret ([79cf59d](https://github.com/pdeslaur/caddy-pocketid/commit/79cf59d784016264d73411e994045aa36af08a39))
