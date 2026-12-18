# Changelog

## [1.4.0](https://github.com/jacaudi/diyddns/compare/v1.3.1...v1.4.0) (2026-12-18)


### Features

* **agent:** renewal writes a pending serial promoted on first use ([#175](https://github.com/jacaudi/diyddns/issues/175)) ([c16069b](https://github.com/jacaudi/diyddns/commit/c16069bb6a8d26845b0449eb7e5cc7d056fd8124))
* **agent:** step-3 endpoint storing the client's pending secret ([#175](https://github.com/jacaudi/diyddns/issues/175)) ([1bc4148](https://github.com/jacaudi/diyddns/commit/1bc4148d2cb14bd14c4d48c9c841f8cdec00e213))
* **agenttls:** CA state, startup rules and flock lock ([#173](https://github.com/jacaudi/diyddns/issues/173)) ([84ef018](https://github.com/jacaudi/diyddns/commit/84ef018703269ae9bc0a0f05eea1fc7d91261880))
* **agenttls:** device cert issuance and client verification ([#173](https://github.com/jacaudi/diyddns/issues/173)) ([874b4c3](https://github.com/jacaudi/diyddns/commit/874b4c3e6fd2b15192b30a0e9499fb811af83f09))
* **agenttls:** hot-swappable serving cert with re-issue policy ([#173](https://github.com/jacaudi/diyddns/issues/173)) ([efb08ca](https://github.com/jacaudi/diyddns/commit/efb08caea4d90be7da92674c682d1c2c060c3279))
* **api:** admin rotation mark, fleet mark and cancel ([#175](https://github.com/jacaudi/diyddns/issues/175)) ([bf11012](https://github.com/jacaudi/diyddns/commit/bf110124e1db4ea81debf946432e8cb61e062673))
* **api:** agent listener handler with HTTP-layer client-cert checks ([#173](https://github.com/jacaudi/diyddns/issues/173)) ([33a9ddf](https://github.com/jacaudi/diyddns/commit/33a9ddf979b7f3c23051f547862eca91ea099c53))
* **api:** device cert endpoint, agent_mtls capability, require_mtls gate ([#173](https://github.com/jacaudi/diyddns/issues/173)) ([d3f09f5](https://github.com/jacaudi/diyddns/commit/d3f09f50019d199a8f307894f71f94c699ca399b))
* **api:** observe the origin address per listener ([fd021a7](https://github.com/jacaudi/diyddns/commit/fd021a754c707492b20a798651279e9b3c347e13))
* **audit:** record the resolved client IP ([a1979e3](https://github.com/jacaudi/diyddns/commit/a1979e34ceb190a8294c571855b0904d0eb6e5ed))
* **auth:** verify current then pending secret and promote; drop secret cache ([#175](https://github.com/jacaudi/diyddns/issues/175)) ([1a2ef22](https://github.com/jacaudi/diyddns/commit/1a2ef22732af78eb2b3212c27a94ef6c93be37e9))
* **checkin:** reported/observed/none per family ([18ce8b9](https://github.com/jacaudi/diyddns/commit/18ce8b9390fc28e5a84a729b30b6c0f69c095228))
* **checkin:** rotation capability, listener flag and rotation response ([#175](https://github.com/jacaudi/diyddns/issues/175)) ([577a50d](https://github.com/jacaudi/diyddns/commit/577a50d2635b9bdb16a7bf4441e6a69a19c46149))
* **client:** drive secret and cert rotation from check-in ([#175](https://github.com/jacaudi/diyddns/issues/175)) ([f03267d](https://github.com/jacaudi/diyddns/commit/f03267d350226ea46850ba3122363e197661a6ef))
* **client:** ip_source, observed_ip and family-pinned transport ([82c7e3c](https://github.com/jacaudi/diyddns/commit/82c7e3ced0481cbb4142765f76ed1ec90ee3225b))
* **clientip:** trusted-proxy origin resolution ([c93e2b2](https://github.com/jacaudi/diyddns/commit/c93e2b2415274bde3a6dc527ededbb15f6ce8f00))
* **client:** mTLS manager with probation, commit, renewal and recovery ([#173](https://github.com/jacaudi/diyddns/issues/173)) ([8010b3b](https://github.com/jacaudi/diyddns/commit/8010b3b1816ec1fcdc7a14953c984266648b2c82))
* **client:** mtls reset command, enroll provisioning, run via mTLS manager ([#173](https://github.com/jacaudi/diyddns/issues/173)) ([db9dd1b](https://github.com/jacaudi/diyddns/commit/db9dd1b21345d0e3944fbfa2030dda6616b61eb5))
* **client:** mtls.json state file and key/CSR generation ([#173](https://github.com/jacaudi/diyddns/issues/173)) ([9808e2a](https://github.com/jacaudi/diyddns/commit/9808e2ae1eeec21cba523d50f88daab75fe9e44b))
* **client:** per-family check-ins with auto lookup fallback ([fd1c868](https://github.com/jacaudi/diyddns/commit/fd1c868529b0bf0172ce30254c0b427e0c1e3ab6))
* **client:** run.ip_discovery wiring ([18a0627](https://github.com/jacaudi/diyddns/commit/18a0627405d63fa0b2cb01eceea0ce32fa933635))
* **client:** shared two-key signing and step-3 submit ([#175](https://github.com/jacaudi/diyddns/issues/175)) ([0374fc1](https://github.com/jacaudi/diyddns/commit/0374fc11bc566d06a866c331a27f977f0e0af131))
* **client:** TLS options, self/cert calls and coded error parsing ([#173](https://github.com/jacaudi/diyddns/issues/173)) ([aaafa6d](https://github.com/jacaudi/diyddns/commit/aaafa6d1ba0084f0e1356d915fedeec139edd094))
* **config:** agent.* listener keys and run.insecure_provision ([#173](https://github.com/jacaudi/diyddns/issues/173)) ([aefe846](https://github.com/jacaudi/diyddns/commit/aefe8462019381d709f00ced2213152a695ecc0b))
* **config:** trusted_proxies, agent.proxy_protocol, run.ip_discovery ([aee1c7c](https://github.com/jacaudi/diyddns/commit/aee1c7ca1daa569939e423bfcb5e03df0a912d34))
* **server:** agent mTLS listener, CA startup, lock and cert refresh ([#173](https://github.com/jacaudi/diyddns/issues/173)) ([28746f2](https://github.com/jacaudi/diyddns/commit/28746f2e97e143216335cf3cb29579db37f948f5))
* **server:** ca promote-backup and ca reset operator commands ([#173](https://github.com/jacaudi/diyddns/issues/173)) ([be35a68](https://github.com/jacaudi/diyddns/commit/be35a6878f77d5482d076be1567aa6735a759aa2))
* **server:** optional PROXY v2 on the agent listener ([87b45b5](https://github.com/jacaudi/diyddns/commit/87b45b5c87e81183e383e144ee5b09dee4520ea7))
* **service:** device cert issuance policy and admin clear ([#173](https://github.com/jacaudi/diyddns/issues/173)) ([365836c](https://github.com/jacaudi/diyddns/commit/365836c69f44a9ee7267c95d925e2608ad25dfdf))
* **service:** RotationService with mark, cancel and promote ([#175](https://github.com/jacaudi/diyddns/issues/175)) ([ca9c0a9](https://github.com/jacaudi/diyddns/commit/ca9c0a9fdc8cee125b120562f10b2090e90f3d54))
* **store:** agent_ca table and device cert columns ([#173](https://github.com/jacaudi/diyddns/issues/173)) ([855d846](https://github.com/jacaudi/diyddns/commit/855d8465120e0daf13decc8234c2e451cb6a9102))
* **store:** rotation columns on devices ([#175](https://github.com/jacaudi/diyddns/issues/175)) ([c893193](https://github.com/jacaudi/diyddns/commit/c89319337a3d4df7606c40f8b51a40c478a5e590))
* **store:** rotation mark, cancel, pending and promote writes ([#175](https://github.com/jacaudi/diyddns/issues/175)) ([2e1cd0e](https://github.com/jacaudi/diyddns/commit/2e1cd0eae9e4785c26bf8c66535c1586087538a6))
* **store:** time statements through a connector wrapper ([#103](https://github.com/jacaudi/diyddns/issues/103)) ([efa8d94](https://github.com/jacaudi/diyddns/commit/efa8d94af42111832bedb064256dab5e548b6103))
* **store:** warn when a statement holds the connection 500ms or longer ([#103](https://github.com/jacaudi/diyddns/issues/103)) ([8d7bf73](https://github.com/jacaudi/diyddns/commit/8d7bf7390f02ef24bc5ee69d7b09cf6e75b4da58))
* **webui:** Reset certificate on the admin device page ([#173](https://github.com/jacaudi/diyddns/issues/173)) ([827514c](https://github.com/jacaudi/diyddns/commit/827514c62278364a50dafc9f4ccc81975aaf437b))
* **webui:** rotation status, admin rotate/cancel and pending tile ([#175](https://github.com/jacaudi/diyddns/issues/175)) ([0732863](https://github.com/jacaudi/diyddns/commit/0732863223079a7389de281a0912dc33f52ba898))


### Bug Fixes

* **agenttls:** fsync the key directory after create and rename ([#173](https://github.com/jacaudi/diyddns/issues/173)) ([1b6257c](https://github.com/jacaudi/diyddns/commit/1b6257c52bf101478931ab5da5bc084fcd37a730))
* **api:** capabilities reports the configured HMAC skew window (ponytail [#11](https://github.com/jacaudi/diyddns/issues/11)) ([20da025](https://github.com/jacaudi/diyddns/commit/20da0251e12597df42d44ac1fe9ba2fb55212551))
* **api:** challenge on agent-port 401s ([#191](https://github.com/jacaudi/diyddns/issues/191)) ([1a93383](https://github.com/jacaudi/diyddns/commit/1a93383b8b5b2f7c72e66eb19e16ce501a81cfb4))
* **checkin:** rate-limit the dropped-family WARN per family ([d26aa86](https://github.com/jacaudi/diyddns/commit/d26aa86ce8d3156288be787a5222610361a175b6))
* **client:** drop the unusable network parameter from newPinnedDialer ([59f8ee8](https://github.com/jacaudi/diyddns/commit/59f8ee8a28c222df9cda526c9260354439dcf749))
* **client:** fall back to the current key when a pending-signed request is redirected ([#175](https://github.com/jacaudi/diyddns/issues/175)) ([8e7ead5](https://github.com/jacaudi/diyddns/commit/8e7ead5e8d3034bffbf7bae456d404deef402133))
* **client:** promote only on a validated reply and never follow redirects with the pending key ([#175](https://github.com/jacaudi/diyddns/issues/175)) ([5d32927](https://github.com/jacaudi/diyddns/commit/5d32927efa2f6ce0fe393492424c2ab4ec3bee0d))
* **deps:** bump Go to 1.27.3 and golang.org/x/net to v0.62.0 ([850d178](https://github.com/jacaudi/diyddns/commit/850d1786f6adcfec15b4961b74d9ee58e386a21f))
* **deps:** bump go to 1.27.5 and golang.org/x/net to v0.65.0 ([65751fd](https://github.com/jacaudi/diyddns/commit/65751fd4b921c191832156b28b5a012ee7d230bc))
* send a WWW-Authenticate challenge with every 401 ([ec24a59](https://github.com/jacaudi/diyddns/commit/ec24a59f3cd3718a081d0edf0002752162eb790a)), refs [#191](https://github.com/jacaudi/diyddns/issues/191)
* **server:** audit every rotation completion and name promote failures ([#175](https://github.com/jacaudi/diyddns/issues/175)) ([76cee32](https://github.com/jacaudi/diyddns/commit/76cee32d6fcd14a0f7be8019a3340df37c70ef6d))
* **server:** promote-backup rerun restores a lost or wrong ca.key ([#173](https://github.com/jacaudi/diyddns/issues/173)) ([facf5a1](https://github.com/jacaudi/diyddns/commit/facf5a1a3eb702729057ac2d716afc38dc966507))
* **server:** wait for the pruner before releasing the agent.tls.dir lock ([#173](https://github.com/jacaudi/diyddns/issues/173)) ([4a67abe](https://github.com/jacaudi/diyddns/commit/4a67abe5c0de9dffea3f84b4a4aaf0ce03b01689))
* **store:** time COMMIT and ROLLBACK, which modernc runs outside ExecContext ([#103](https://github.com/jacaudi/diyddns/issues/103)) ([0df99dd](https://github.com/jacaudi/diyddns/commit/0df99ddfa4151dc520dfe345feeeb68821f9a39e))
* **taskfile:** make db:backup actually back up (ponytail [#21](https://github.com/jacaudi/diyddns/issues/21)) ([0fcace2](https://github.com/jacaudi/diyddns/commit/0fcace2000e0c40176aba37998c137082372fad0))
* **telemetry:** move semconv imports to v1.45.0 for otel v1.48.0 ([2228786](https://github.com/jacaudi/diyddns/commit/22287868bfdc72315a69dfa933f9ed4cfc9f1a8f))
* **webui:** name HTTPS when passkeys cannot run, instead of a raw TypeError ([cc9f2e1](https://github.com/jacaudi/diyddns/commit/cc9f2e10b4f77d4ac235f23dc7ee257dddb9d773)), refs [#74](https://github.com/jacaudi/diyddns/issues/74)

## [1.3.1](https://github.com/jacaudi/diyddns/compare/v1.3.0...v1.3.1) (2026-10-04)


### Bug Fixes

* **service:** report a store failure in the first-run claim and passkey login as a failure ([bc0529d](https://github.com/jacaudi/diyddns/commit/bc0529db9eb374f6c70805b31acaa8b785e36e52)), closes [#190](https://github.com/jacaudi/diyddns/issues/190)

## [1.3.0](https://github.com/jacaudi/diyddns/compare/v1.2.0...v1.3.0) (2026-10-02)


### Features

* **service:** log why a passkey ceremony was rejected ([d558275](https://github.com/jacaudi/diyddns/commit/d5582752ed86790a440ec995bda40e1f41901b11)), closes [#91](https://github.com/jacaudi/diyddns/issues/91)
* **service:** log why a registration link or an enrollment code was rejected ([29a0367](https://github.com/jacaudi/diyddns/commit/29a0367073ce23713577ec08ba106ff4ddd19bfa)), closes [#91](https://github.com/jacaudi/diyddns/issues/91)


### Bug Fixes

* **api:** answer an enrollment store failure with a logged 500, and a label clash with 409 ([4d82a1d](https://github.com/jacaudi/diyddns/commit/4d82a1d4cd751b5a5b6791b5c3fdc1f6adff7b74)), closes [#9](https://github.com/jacaudi/diyddns/issues/9)
* **api:** route register/begin and register/finish on the token, not the email ([16472f3](https://github.com/jacaudi/diyddns/commit/16472f394a60f0d457f6b5b0c8af627b88caa3f8)), closes [#188](https://github.com/jacaudi/diyddns/issues/188)
* **middleware:** do not write a 500 after the response has started ([390c9b4](https://github.com/jacaudi/diyddns/commit/390c9b4b809af08c4b0f7901a84633f91b5a4af5)), closes [#7](https://github.com/jacaudi/diyddns/issues/7)
* **register:** render /register from the token's state; link holders are never asked for an email ([9e29167](https://github.com/jacaudi/diyddns/commit/9e2916728a74a2526ec6873d7cce7f782ac0b879)), closes [#188](https://github.com/jacaudi/diyddns/issues/188)
* **service:** a code lost to a concurrent redeem is a lost race, not a label clash ([bef1845](https://github.com/jacaudi/diyddns/commit/bef1845b6eac6fedc03edb4788f706cb1de610d0)), closes [#9](https://github.com/jacaudi/diyddns/issues/9)
* **service:** classify a /register token on the server ([53e6a1e](https://github.com/jacaudi/diyddns/commit/53e6a1e12050170f0ba216aa8ded52fb14f09bba)), closes [#188](https://github.com/jacaudi/diyddns/issues/188)
* **webui:** call the admin page Accounts, and name what each tile counts ([7123562](https://github.com/jacaudi/diyddns/commit/71235622453d5b60a764ce5bc77f95c9c0a1f761)), closes [#189](https://github.com/jacaudi/diyddns/issues/189)

## [1.2.0](https://github.com/jacaudi/diyddns/compare/v1.1.0...v1.2.0) (2026-10-01)


### Features

* **email:** display-name email.from; one bad value or slow peer no longer suppresses others' mail ([#185](https://github.com/jacaudi/diyddns/issues/185)) ([1ab3928](https://github.com/jacaudi/diyddns/commit/1ab3928c2f350a9056f182a800b016016bd2f64c))

## [1.1.0](https://github.com/jacaudi/diyddns/compare/v1.0.0...v1.1.0) (2026-09-30)


### Features

* **auth:** invite lifecycle — registration link TTL (default now 15m, was 1h), registration status, re-invite ([#181](https://github.com/jacaudi/diyddns/issues/181)) ([bcf96f6](https://github.com/jacaudi/diyddns/commit/bcf96f684179411e25f1da2aacf919103c3c51ee))

## [1.0.0](https://github.com/jacaudi/diyddns/compare/v0.6.0...v1.0.0) (2026-09-21)


### ⚠ BREAKING CHANGES

* **api:** /api/openapi, /api/docs, /api/schemas (and the /agent equivalents) return 404. Every JSON response's $schema field and Link header also moved to the versioned path. Point any bookmarked docs page or external OpenAPI client generator at /api/v1/openapi instead.

### Features

* **admin:** deduplicated cross-device IP list via session-authed REST ([a185a76](https://github.com/jacaudi/diyddns/commit/a185a767652dcf073d65982bc7f00e698b337938)), closes [#150](https://github.com/jacaudi/diyddns/issues/150)
* **admin:** open any device from the admin list, read-only, with disable and enable ([5cf3b5d](https://github.com/jacaudi/diyddns/commit/5cf3b5d0853f5a925461db1ba7f6ed4b5dd16b6c)), closes [#132](https://github.com/jacaudi/diyddns/issues/132)
* **admin:** read any device with its owner, and disable or enable it as an admin ([fde36fa](https://github.com/jacaudi/diyddns/commit/fde36fa70b5cccbf9c8ba1d81b90b2260b0b2be4))
* **api:** account-scoped API keys for programmatic /api/v1 access ([#169](https://github.com/jacaudi/diyddns/issues/169)) ([03cf1e2](https://github.com/jacaudi/diyddns/commit/03cf1e27fc5e65dcca8d3ebe98f43d4fc879d1c5))
* **api:** expose the email-change flow (self-service + admin) over REST ([990d9b0](https://github.com/jacaudi/diyddns/commit/990d9b063824f9c4cb4930e019f52343035fad34)), closes [#151](https://github.com/jacaudi/diyddns/issues/151)
* **api:** expose feed-token management over REST ([ffdbd7b](https://github.com/jacaudi/diyddns/commit/ffdbd7b32b31a7db607e8d51fb7993cfdc8d2b33)), closes [#153](https://github.com/jacaudi/diyddns/issues/153)
* **api:** expose outbound notification-endpoint management over REST ([4ba1eeb](https://github.com/jacaudi/diyddns/commit/4ba1eeb35edcd4500bb23ce4614de83206d4d834)), closes [#152](https://github.com/jacaudi/diyddns/issues/152)
* **email:** owner notice for an admin device state change, with an ASCII fold for the label ([90bd092](https://github.com/jacaudi/diyddns/commit/90bd092efde746e261d8cccf705431e5301217b3))
* **webui:** collapse admin nav into a dropdown and slim the user chip ([78262f1](https://github.com/jacaudi/diyddns/commit/78262f101393b779c4035b1f0e94cc32d3504bf4)), closes [#145](https://github.com/jacaudi/diyddns/issues/145) [#146](https://github.com/jacaudi/diyddns/issues/146)


### Bug Fixes

* **account:** clear the leaked link, drop operator copy from the self-service reveal, and correct docs.md ([8e20977](https://github.com/jacaudi/diyddns/commit/8e209770e7c73fda8498d882937622962794c25a))
* **account:** show the confirmation link on screen when no mailer is configured ([8c229fe](https://github.com/jacaudi/diyddns/commit/8c229fec1503b5fda50cb169d675c316a490f5bf)), closes [#144](https://github.com/jacaudi/diyddns/issues/144)
* **admin:** lint, comment accuracy, and test coverage from the [#132](https://github.com/jacaudi/diyddns/issues/132) integration review ([ac8470b](https://github.com/jacaudi/diyddns/commit/ac8470bc997837fb8bf7e5c8bf6effd23da341ef))
* **admin:** source device-IP list from ListFeed, not ListAll, for staleness parity with devices.json ([1333d5c](https://github.com/jacaudi/diyddns/commit/1333d5c585559ac40cebf496f59dd1585e03ebfd))
* **api:** close [#151](https://github.com/jacaudi/diyddns/issues/151) review gaps in email-change mapper coverage and comments ([b07d3f9](https://github.com/jacaudi/diyddns/commit/b07d3f95c97caaabe929e185c7cb3a2cf628be63))
* **api:** close [#152](https://github.com/jacaudi/diyddns/issues/152) review gaps in notification-endpoint REST ops ([d1db1ea](https://github.com/jacaudi/diyddns/commit/d1db1ea617cf0d21325131f2ff43942b5e6ffdd2))
* **api:** review fixes for feed-token REST (label validation, auth coverage, wiring test) ([5255aa6](https://github.com/jacaudi/diyddns/commit/5255aa6b547dc8fe594a34aee1d1c5f39dafd680))
* **api:** version the OpenAPI, docs, and schemas meta paths ([0c87418](https://github.com/jacaudi/diyddns/commit/0c87418313c1c699c5daec6cdfa2eb670d87f872)), closes [#148](https://github.com/jacaudi/diyddns/issues/148)
* **webui:** handle long values, doc the inventory entry, and polish the code chip ([c8fe76e](https://github.com/jacaudi/diyddns/commit/c8fe76e0d599b1860742c321e7183627d0e5a691))
* **webui:** highlight the Admin trigger on admin pages, fix mobile dropdown, review cleanup ([067a445](https://github.com/jacaudi/diyddns/commit/067a44595437597990f1538c969a78511eb1e2b4))
* **webui:** let wide-table pages use available width instead of a flat 1080px cap ([6bd42de](https://github.com/jacaudi/diyddns/commit/6bd42de24c1257d2ca063dbc42ea5e7889c941b0)), closes [#147](https://github.com/jacaudi/diyddns/issues/147)
* **webui:** redirect unauthenticated 404s to /login instead of a raw 404 ([#170](https://github.com/jacaudi/diyddns/issues/170)) ([ac10a9b](https://github.com/jacaudi/diyddns/commit/ac10a9b3176f522adbd736878aa13a9076b36aaf)), closes [#168](https://github.com/jacaudi/diyddns/issues/168)
* **webui:** size wide-table pages to their content, not a guessed 1600px ([3e61f08](https://github.com/jacaudi/diyddns/commit/3e61f08507178abfa4c2a2f0f5eb18a1dca39fcf))
* **webui:** style bare &lt;code&gt; so confirm-dialog target names read as code ([880c07d](https://github.com/jacaudi/diyddns/commit/880c07d1910b2faeff7df8cb721f0d021bbe640c)), closes [#143](https://github.com/jacaudi/diyddns/issues/143)

## [0.6.0](https://github.com/jacaudi/diyddns/compare/v0.5.0...v0.6.0) (2026-09-19)


### ⚠ BREAKING CHANGES

* **email:** send email through Apprise instead of net/smtp ([#142](https://github.com/jacaudi/diyddns/issues/142))
* **config:** feed.enabled now defaults to true. A deployment that never set it explicitly gains the /feed/v1 routes and the /admin/feed page on upgrade. Set feed.enabled: false to keep the previous behaviour.

### Features

* **config:** enable the gateway feed by default ([5cb91ac](https://github.com/jacaudi/diyddns/commit/5cb91ac412fe8a0e94a7cd76a102ccaca3938ae9))
* **email:** send email through Apprise instead of net/smtp ([#142](https://github.com/jacaudi/diyddns/issues/142)) ([dfd31bf](https://github.com/jacaudi/diyddns/commit/dfd31bfdf87bb91efe75e00da4dce5bc23eab5ef))


### Bug Fixes

* **server:** log health-check requests at debug, not info ([3de00e9](https://github.com/jacaudi/diyddns/commit/3de00e9509b144dee0eb2c1d4a1f5ee25d0e273b))

## [0.5.0](https://github.com/jacaudi/diyddns/compare/v0.4.0...v0.5.0) (2026-09-18)


### ⚠ BREAKING CHANGES

* **server:** turning on feed.expire_after_days changes behaviour for existing deployments on their first boot. The migration seeds the per-family confirmation instants from last_seen_at, so any device silent for longer than the window (21 days by default) is already past every warning rung and has its address cleared on the very first sweep, with no warning email beforehand. A deployment carrying 30 long-dead devices drops their addresses and sends 30 owner emails plus one admin digest within the hour. Set feed.expire_after_days: 0 -- the documented opt-out -- to keep the previous behaviour and leave the sweeper unbuilt.

### Features

* allow an account's email address to be changed ([e0f2a7a](https://github.com/jacaudi/diyddns/commit/e0f2a7a6fc1a21b915e85a7060f8213db7a377c3))
* **config:** add feed.expire_after_days for the [#127](https://github.com/jacaudi/diyddns/issues/127) staleness policy ([caf1750](https://github.com/jacaudi/diyddns/commit/caf1750c90a625c492dc0e10ef6c4e24bbc0e1b1))
* **email:** bodies for confirming, warning about and announcing an address change ([#131](https://github.com/jacaudi/diyddns/issues/131)) ([32521b3](https://github.com/jacaudi/diyddns/commit/32521b3020133884a0e359799f14dea6fd9287ef))
* **oidc:** a linked account's address follows its IdP; wire EmailChangeService; prune expired pending changes ([#131](https://github.com/jacaudi/diyddns/issues/131)) ([a3322a5](https://github.com/jacaudi/diyddns/commit/a3322a5880f25a75162a8bc49f4be99a95da9c32))
* **server:** construct and gate the staleness sweeper ([5f07c83](https://github.com/jacaudi/diyddns/commit/5f07c83fef3244a23c22b457ae60c975f562fe8a)), closes [#127](https://github.com/jacaudi/diyddns/issues/127)
* **server:** sweep unconfirmed addresses out of the gateway feed ([9699f28](https://github.com/jacaudi/diyddns/commit/9699f28942d328d68245762b3b8ee77be379dab0)), closes [#127](https://github.com/jacaudi/diyddns/issues/127)
* **service:** confirm, admin-set and IdP-sync an email address, deleting stale grants ([bc2252a](https://github.com/jacaudi/diyddns/commit/bc2252a6b7e4d274e044008a89ca2e29ba6599dd))
* **service:** stage a self-service email change behind new-address confirmation ([bb43c61](https://github.com/jacaudi/diyddns/commit/bb43c61fb804a4ffdf0265c5ddf87b581752c729))
* **stale:** add the window and warning-ladder arithmetic ([fae319c](https://github.com/jacaudi/diyddns/commit/fae319cf7225afa5ea683ea993eeb1fd688cd0b0)), closes [#127](https://github.com/jacaudi/diyddns/issues/127)
* **stale:** render and deliver the staleness notices ([7433e31](https://github.com/jacaudi/diyddns/commit/7433e31f5680a7588e61c6645a0bd49dab39dfd9)), closes [#127](https://github.com/jacaudi/diyddns/issues/127)
* **store:** add the per-family confirmation and warn-level columns ([2beb3ad](https://github.com/jacaudi/diyddns/commit/2beb3ad8932cc59a7d2235e1de1025db11b2743b)), closes [#127](https://github.com/jacaudi/diyddns/issues/127)
* **store:** expire an address family and emit the resulting event ([8b31f89](https://github.com/jacaudi/diyddns/commit/8b31f890fff2d6e3c4e773ee33e80f993a25dcb3)), closes [#127](https://github.com/jacaudi/diyddns/issues/127)
* **store:** stage, confirm and clear a pending email change on the users row ([e2612f3](https://github.com/jacaudi/diyddns/commit/e2612f36862555504ee89d4581d749dcac61a9fa))
* **store:** track per-family confirmation instants on every contact ([e6ebccc](https://github.com/jacaudi/diyddns/commit/e6ebccc58a4fbc70c602f832d33d4aab975a3852)), closes [#127](https://github.com/jacaudi/diyddns/issues/127)
* **webui:** change your own email address from the account page, confirmed from the new inbox ([19d0fbe](https://github.com/jacaudi/diyddns/commit/19d0fbe729532f73e6667656f85d91ddeb2f3d19))
* **webui:** enforce the design system: width scale, component inventory, CI checks ([527aea1](https://github.com/jacaudi/diyddns/commit/527aea1ed44579aa9f1501e12c73be2be3b855a2))
* **webui:** label the admin device list "All Devices" ([906d52c](https://github.com/jacaudi/diyddns/commit/906d52c64c417c7e5f93a4b3ae6311619857812a))
* **webui:** let an admin set a user's email address from the user page ([d5659c5](https://github.com/jacaudi/diyddns/commit/d5659c5d6c384604e9a11c45e5d2dbb47ec31d2d))
* **webui:** put every typed confirmation behind the modal it already had ([25a3096](https://github.com/jacaudi/diyddns/commit/25a30969a8d847fe92d00159e9362c60bcaaaaaa))
* **webui:** show the last-known address and an expiry countdown ([5f9a9de](https://github.com/jacaudi/diyddns/commit/5f9a9de39426d7e3c815ad6760622f8e56f1a5ce)), closes [#127](https://github.com/jacaudi/diyddns/issues/127)


### Bug Fixes

* **audit:** record actor and IP on user.logout ([#137](https://github.com/jacaudi/diyddns/issues/137)) ([9e892ad](https://github.com/jacaudi/diyddns/commit/9e892ad692689b5b6cece817e38467b5d19f3837)), closes [#134](https://github.com/jacaudi/diyddns/issues/134)
* **email:** stop presenting cancel and contact-admin as an either/or ([3c78969](https://github.com/jacaudi/diyddns/commit/3c78969369ab895d1eae7847a4a90ddfc5527b32))
* **service:** detach the email-change rollback from a canceled request context ([c5047a3](https://github.com/jacaudi/diyddns/commit/c5047a37a6d8751c6a98fc82cfb49480b3a2b00b))
* **service:** deterministic rollback test sync, bound the rollback context ([ad3d37a](https://github.com/jacaudi/diyddns/commit/ad3d37a2472f54d49b98ae4b809c471e2aaa2975))
* **stale:** bound every staleness delivery, and unify the day rendering ([30c8a8e](https://github.com/jacaudi/diyddns/commit/30c8a8e2359c2be34c26d26e85060b6e00ff487f)), closes [#127](https://github.com/jacaudi/diyddns/issues/127)
* **store:** close pending-email review gaps — unpinned assertions, empty-address writes ([c5fae81](https://github.com/jacaudi/diyddns/commit/c5fae81f58e51404d94a5942bfe30bff8dfaee49))
* **webui,email,service:** correct stale docs, mislabeled cancel link, and pin OIDC sync's exceptID ([#131](https://github.com/jacaudi/diyddns/issues/131)) ([9f21f28](https://github.com/jacaudi/diyddns/commit/9f21f2870a4e2091d52a6dd9d447fe1c748d7fe9))
* **webui:** align the form controls and make the quiet controls visible ([9b52efb](https://github.com/jacaudi/diyddns/commit/9b52efbc636a4f61a33d7fdf3bb68a9be5a45a83))
* **webui:** close the responsive card borders, and align the expiry surfaces ([d4a9aba](https://github.com/jacaudi/diyddns/commit/d4a9abaa19d3b2bbcbbc85c20511db83fd7acf2e)), closes [#127](https://github.com/jacaudi/diyddns/issues/127)
* **webui:** give the audit bar a growing field, and draw passkeys as records ([c13efd9](https://github.com/jacaudi/diyddns/commit/c13efd9da82bd1a50b8d8a8d91780a8eaef7e197))
* **webui:** repair the spacing, type and copy-pill rules the UI review found ([425649d](https://github.com/jacaudi/diyddns/commit/425649d7b7d135f6c00448412c019df57e67e1cf))
* **webui:** separate the account page's two acts, and centre Apply properly ([f9cd1d1](https://github.com/jacaudi/diyddns/commit/f9cd1d155ed52a3ac8d84c77617063815262c3ce))

## [0.4.0](https://github.com/jacaudi/diyddns/compare/v0.3.0...v0.4.0) (2026-09-14)


### ⚠ BREAKING CHANGES

* **feed:** notification endpoints configured under the per-user model are removed on upgrade and must be recreated by an admin.
* **email:** the server now refuses to start when email.enabled is true and email.from or server.base_url is non-ASCII or not already in canonical form (email.from with a display name or surrounding whitespace, e.g. "DIYDDNS <noreply@example.com>" instead of "noreply@example.com", is rejected even though it parses). A previously-working config using such a value must be corrected before startup will succeed.

### Features

* **admin:** do not email a recovery link to a disabled account ([#84](https://github.com/jacaudi/diyddns/issues/84)) ([a47401c](https://github.com/jacaudi/diyddns/commit/a47401c5529404c7995d36ed377a52a6084f2212))
* **feed:** admin-only outbound integrations and a gateway feed ([#106](https://github.com/jacaudi/diyddns/issues/106)) ([#109](https://github.com/jacaudi/diyddns/issues/109)) ([949a62f](https://github.com/jacaudi/diyddns/commit/949a62f2c8a330d291a3eaeb476d78dd6c0af16c))
* **notify:** notify configured endpoints when a device's public IP changes ([#99](https://github.com/jacaudi/diyddns/issues/99)) ([3cb3aa5](https://github.com/jacaudi/diyddns/commit/3cb3aa5b80e016b6ff95258e589a1887e1d2cafb))
* **observability:** export logs, metrics and traces over OTLP ([#116](https://github.com/jacaudi/diyddns/issues/116)) ([1f4556b](https://github.com/jacaudi/diyddns/commit/1f4556bd97eb83e32d14ffa9056894bcb3fcfd2b)), closes [#101](https://github.com/jacaudi/diyddns/issues/101)
* **observability:** make the server diagnosable in production ([#104](https://github.com/jacaudi/diyddns/issues/104)) ([b399fee](https://github.com/jacaudi/diyddns/commit/b399fee3c167e68bdf6accef98bb10d48866b861)), closes [#100](https://github.com/jacaudi/diyddns/issues/100)
* **server:** add opt-in retention pruning for ip_history and audit_log ([#96](https://github.com/jacaudi/diyddns/issues/96)) ([1618d8c](https://github.com/jacaudi/diyddns/commit/1618d8c4a754002aa2080b60c4b3af33c9e8f116))
* **webui:** admin page listing every device with current IPs and last seen ([#113](https://github.com/jacaudi/diyddns/issues/113)) ([58b57c2](https://github.com/jacaudi/diyddns/commit/58b57c2b16bdfc3306ecfefeed9d8058d92edb46)), closes [#105](https://github.com/jacaudi/diyddns/issues/105)


### Bug Fixes

* **ci:** make the lint and e2e gates watch what they claim to watch ([#85](https://github.com/jacaudi/diyddns/issues/85)) ([5fa122d](https://github.com/jacaudi/diyddns/commit/5fa122dffdaabc1513384d5965ed2014515b36f3))
* **client:** stop retrying forever once the server has rejected the credential ([#111](https://github.com/jacaudi/diyddns/issues/111)) ([b5f52a7](https://github.com/jacaudi/diyddns/commit/b5f52a77d40e0a8729e409dd0c0c20315be18b2e)), closes [#102](https://github.com/jacaudi/diyddns/issues/102)
* **email:** reject non-ASCII and malformed addresses at every route onto the wire ([#87](https://github.com/jacaudi/diyddns/issues/87)) ([cafd6ef](https://github.com/jacaudi/diyddns/commit/cafd6ef7135fb9d6b39e8353a5ec5784f7586c9e))
* **oidc:** resolve a legacy non-canonical row instead of duplicating the account ([#114](https://github.com/jacaudi/diyddns/issues/114)) ([0b0bd5f](https://github.com/jacaudi/diyddns/commit/0b0bd5f79996402020d3e92ae45a4ab71ef8f9d7)), closes [#93](https://github.com/jacaudi/diyddns/issues/93)
* **service:** pin the self-service audit repairs and stop blaming the database ([#86](https://github.com/jacaudi/diyddns/issues/86)) ([3eed9f8](https://github.com/jacaudi/diyddns/commit/3eed9f8af4bdeff467c917df8ae397a909942a1e))
* **service:** refuse a self-service recovery link for a disabled account ([#110](https://github.com/jacaudi/diyddns/issues/110)) ([1e7089d](https://github.com/jacaudi/diyddns/commit/1e7089df5792856dbbcc9a234fe2ea8d45aeaff1)), closes [#89](https://github.com/jacaudi/diyddns/issues/89)
* **store:** write the device row and its ip_history row in one transaction ([#115](https://github.com/jacaudi/diyddns/issues/115)) ([dbb75b8](https://github.com/jacaudi/diyddns/commit/dbb75b87bf11cfb21bdd0d279ffce8c74539c3ae)), closes [#97](https://github.com/jacaudi/diyddns/issues/97)

## [0.3.0](https://github.com/jacaudi/diyddns/compare/v0.2.0...v0.3.0) (2026-08-19)


### ⚠ BREAKING CHANGES

* **admin:** email invite and recovery links, requiring server.base_url when email is enabled

### Features

* **admin:** email invite and recovery links, requiring server.base_url when email is enabled ([9f9fd20](https://github.com/jacaudi/diyddns/commit/9f9fd20f173e3313210e054202c031c4726016f1)), closes [#52](https://github.com/jacaudi/diyddns/issues/52)

## [0.2.0](https://github.com/jacaudi/diyddns/compare/v0.1.0...v0.2.0) (2026-08-16)


### Features

* **config:** warn at startup when cookie_secure cannot work over plain HTTP ([c8c4e9b](https://github.com/jacaudi/diyddns/commit/c8c4e9bb12e3e6fe6e5dccf9b4aa34692e0e6481))
* **webui:** offer a container install path and fix the UI at phone width ([#70](https://github.com/jacaudi/diyddns/issues/70)) ([171f80a](https://github.com/jacaudi/diyddns/commit/171f80aba918cf9f60d972c6a5e5f97921252106)), closes [#53](https://github.com/jacaudi/diyddns/issues/53) [#63](https://github.com/jacaudi/diyddns/issues/63)


### Bug Fixes

* **build:** bump Go toolchain to 1.25.13 for stdlib security fixes ([#68](https://github.com/jacaudi/diyddns/issues/68)) ([790a0a4](https://github.com/jacaudi/diyddns/commit/790a0a472078b6145ef390624c688514f112e9a9))
* **client/credentials:** close TOCTOU window on non-force Save ([#34](https://github.com/jacaudi/diyddns/issues/34)) ([8cb8e1f](https://github.com/jacaudi/diyddns/commit/8cb8e1fe99df8365b42806dfa61cb36c4e1fb20a))

## 0.1.0 (2026-08-13)


### ⚠ BREAKING CHANGES

* replace local password auth with multi-passkey WebAuthn ([#46](https://github.com/jacaudi/diyddns/issues/46))

### Features

* add version package with build-time identity ([e960db9](https://github.com/jacaudi/diyddns/commit/e960db9337afb87b581d8afe4e97927bf35d28ac))
* **auth:** Plan 04 — HMAC device auth, sessions/CSRF, bootstrap admin ([#8](https://github.com/jacaudi/diyddns/issues/8)) ([373e9b4](https://github.com/jacaudi/diyddns/commit/373e9b428141897f6cf7a369ac3c0f60c47ad4ab))
* **auth:** Plan 05 — OIDC (browser PKCE + agent device-code) ([#17](https://github.com/jacaudi/diyddns/issues/17)) ([d829309](https://github.com/jacaudi/diyddns/commit/d829309221a3c9b1429c0b44948a196d1af62587))
* **client:** add `run` public-IP reporting loop (Plan 07) ([#29](https://github.com/jacaudi/diyddns/issues/29)) ([9f87870](https://github.com/jacaudi/diyddns/commit/9f87870cc3f8c705bb1288cdcfac9ddcd005c69c))
* **client:** add enroll --code and --user enrollment modes ([#31](https://github.com/jacaudi/diyddns/issues/31)) ([537434e](https://github.com/jacaudi/diyddns/commit/537434e6a63de2cec6800269e6ace4f1155137c8))
* **client:** Plan 06 — enroll --oidc device-code client ([#20](https://github.com/jacaudi/diyddns/issues/20)) ([bcf670f](https://github.com/jacaudi/diyddns/commit/bcf670f28f1fb5fad15183963e9b32e1bc0ea302))
* **packaging:** add multi-arch server and client Dockerfiles ([#56](https://github.com/jacaudi/diyddns/issues/56)) ([645af06](https://github.com/jacaudi/diyddns/commit/645af06c7582cc4a31fa22552f29e60d59b3c94c))
* replace local password auth with multi-passkey WebAuthn ([#46](https://github.com/jacaudi/diyddns/issues/46)) ([f62f520](https://github.com/jacaudi/diyddns/commit/f62f5208c0d4761b629f4bc8424b0701f33c82b7))
* scaffold diyddns-client entrypoint with --version ([e70855a](https://github.com/jacaudi/diyddns/commit/e70855a70cee6ffe15dc1333331537d633a84c58))
* scaffold diyddns-server entrypoint with --version ([e58218b](https://github.com/jacaudi/diyddns/commit/e58218b7bea383aba73a10f2c0d83a2f558eefef))
* **server:** Plan 03 — server skeleton & OpenAPI ([#5](https://github.com/jacaudi/diyddns/issues/5)) ([677646a](https://github.com/jacaudi/diyddns/commit/677646a993109d1d8340b98d027454fea56af5e5))
* **services:** device-management + admin /api/v1 endpoints (Plan 09) ([#33](https://github.com/jacaudi/diyddns/issues/33)) ([ff5cac1](https://github.com/jacaudi/diyddns/commit/ff5cac1e603888e57782584ed3a375828e575062))
* **store:** add audit_log repository with filter and prune ([435f9af](https://github.com/jacaudi/diyddns/commit/435f9afae063f1d5a145679f2076e7f2d761a093))
* **store:** add bootstrap repository for one-time admin claim ([632266a](https://github.com/jacaudi/diyddns/commit/632266adddf275371337c14c85ce6155995acb51))
* **store:** add devices repository with IP/metadata update and rotation ([a4b43df](https://github.com/jacaudi/diyddns/commit/a4b43dfd9aec489f5fa24578133710b23ab26d6d))
* **store:** add enrollment_codes repository with single-use Consume ([966720a](https://github.com/jacaudi/diyddns/commit/966720a164c1a0648101a589a07ce30825d2f175))
* **store:** add ErrNotFound and ErrConflict sentinel errors ([253a18d](https://github.com/jacaudi/diyddns/commit/253a18d941640a9cf1af44d52ad86b4d83f9fd93))
* **store:** add goose-driven Migrate function ([64436d3](https://github.com/jacaudi/diyddns/commit/64436d39b5f0a2fca5820f4817ae749670697773))
* **store:** add initial schema migration ([68b85bd](https://github.com/jacaudi/diyddns/commit/68b85bd063d144010e2d16a650b60011180adeae))
* **store:** add ip_history repository with cursor pagination and always-keep-latest prune ([d0eea2c](https://github.com/jacaudi/diyddns/commit/d0eea2c2e065d3424be68cb6f6f2d6b650bf39c6))
* **store:** add NewID UUIDv7 generator ([6d42e61](https://github.com/jacaudi/diyddns/commit/6d42e61006e4f73e4268ecd62f1104e39c7c09ac))
* **store:** add NowUnix and UnixToTime helpers ([1d5a870](https://github.com/jacaudi/diyddns/commit/1d5a870d43871d54558321ee9829c044da75f719))
* **store:** add replay_nonces repository for HMAC replay defense ([38ef614](https://github.com/jacaudi/diyddns/commit/38ef61482ccce29c08719fcaa1ee4b793f16f4f1))
* **store:** add sessions repository with sliding TTL and prune ([16ceb6e](https://github.com/jacaudi/diyddns/commit/16ceb6e098aca76c388b41e7e164b64f9cc026e3))
* **store:** add Store type with Open/Close and migrate-on-open ([474cab2](https://github.com/jacaudi/diyddns/commit/474cab2a19b3a2fa8ce8a1c9e9dbdd3b3ef54c00))
* **store:** add users repository with CRUD and OIDC lookup ([026df3f](https://github.com/jacaudi/diyddns/commit/026df3f45345afc182adc8856cd6add84a6a98c2))
* **store:** apply WAL/FK/sync/busy_timeout pragmas per connection ([bbc1784](https://github.com/jacaudi/diyddns/commit/bbc1784a69770baabc5f568e92415f1788c37823))
* **store:** embed migrations via go:embed ([6dcf6eb](https://github.com/jacaudi/diyddns/commit/6dcf6ebcb6e14caaae63eafb2cf4140e36067093))
* **store:** SQLite persistence layer (Plan 02) ([0bb2dbd](https://github.com/jacaudi/diyddns/commit/0bb2dbde7dcd6b1bdfe0f3a48451abf626926436))
* **webui:** add the eight server-rendered web UI screens ([#50](https://github.com/jacaudi/diyddns/issues/50)) ([312b768](https://github.com/jacaudi/diyddns/commit/312b76866dc7172c101e3389f0d9f0f154cbf6de))


### Bug Fixes

* handle partial-info combinations in version.Info.String ([2071286](https://github.com/jacaudi/diyddns/commit/2071286538459893c3664307c5a64b3e15345109))
* **packaging:** make the documented quickstart and client container actually work ([#61](https://github.com/jacaudi/diyddns/issues/61)) ([6429da4](https://github.com/jacaudi/diyddns/commit/6429da4b8d0cc6ba656ac15e568dbdedceb2a4b4))
* **store:** set enrollment_codes.device_id ON DELETE SET NULL so device deletion works ([#3](https://github.com/jacaudi/diyddns/issues/3)) ([8751ae5](https://github.com/jacaudi/diyddns/commit/8751ae5771b6f6dc33c36f84a2ba53a23c2e7cf0))
* **webui:** repair the first-run passkey flow and cover the browser client ([#49](https://github.com/jacaudi/diyddns/issues/49)) ([db686bb](https://github.com/jacaudi/diyddns/commit/db686bb31489244530cad771a7911be2ca5b8f8d))

## Changelog

This file is maintained automatically by
[release-please](https://github.com/googleapis/release-please) from Conventional
Commits. Do not edit by hand.
