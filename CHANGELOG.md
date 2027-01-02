# Changelog

## [0.8.0](https://github.com/n6g7/kpa/compare/v0.7.1...v0.8.0) (2027-01-02)


### Features

* **android:** add the app's frame ([#316](https://github.com/n6g7/kpa/issues/316)) ([813a46a](https://github.com/n6g7/kpa/commit/813a46a33cf5372842a1a66d4dc1ee0398b77f78))
* **android:** fill service, first layer: apps by package, listed browsers, field detection ([#317](https://github.com/n6g7/kpa/issues/317)) ([dbfd724](https://github.com/n6g7/kpa/commit/dbfd7248a180fd1e48b712d2b8ecef6b28a0f59b))
* **android:** the app front end and the unlock (T8) ([#320](https://github.com/n6g7/kpa/issues/320)) ([e545c2d](https://github.com/n6g7/kpa/commit/e545c2d53bd3ff51432f1efd85e8a1dc6ffd63a3))


### Bug Fixes

* **android:** let the host's keyboard type into the emulator ([#325](https://github.com/n6g7/kpa/issues/325)) ([15bfa5f](https://github.com/n6g7/kpa/commit/15bfa5f6ba475e8567ec8247350dc792f4dc639a))

## [0.7.1](https://github.com/n6g7/kpa/compare/v0.7.0...v0.7.1) (2027-01-02)


### Bug Fixes

* **macos:** give kpa.app an icon macOS draws without a plate ([#318](https://github.com/n6g7/kpa/issues/318)) ([a26f842](https://github.com/n6g7/kpa/commit/a26f84223cd4f0ebfb7f369abbcc9014836af908))

## [0.7.0](https://github.com/n6g7/kpa/compare/v0.6.0...v0.7.0) (2026-12-31)


### ⚠ BREAKING CHANGES

* **config:** Touch ID approvals are now opt-in with `device_check = true`; a macOS config that serves SSH keys needs `ssh_agent.confirm_prompt` or `device_check = true`.

### Features

* approve SSH signatures and passkeys with Touch ID on macOS ([#244](https://github.com/n6g7/kpa/issues/244)) ([99ec093](https://github.com/n6g7/kpa/commit/99ec093408b82ecbd09f30b05fb6523786641904))
* **browser:** register host manifests in a Mac's browser directories ([#249](https://github.com/n6g7/kpa/issues/249)) ([bd5c9c0](https://github.com/n6g7/kpa/commit/bd5c9c0567cbc58674dbf268cfc71c8e496083a9))
* build and serve on macOS with no display session ([#238](https://github.com/n6g7/kpa/issues/238)) ([ec0010d](https://github.com/n6g7/kpa/commit/ec0010dbe0f20542420f3caf0425527ef6b8bb83))
* **config:** default device_check to false ([#280](https://github.com/n6g7/kpa/issues/280)) ([720fdda](https://github.com/n6g7/kpa/commit/720fddae423234f38e527b401bff3f146c5c37da))
* copy to the macOS pasteboard ([#245](https://github.com/n6g7/kpa/issues/245)) ([63e4736](https://github.com/n6g7/kpa/commit/63e47363f4f012951cc09f96c9940097f33a189e))
* **extension:** open the settings from the popup ([#251](https://github.com/n6g7/kpa/issues/251)) ([6118b01](https://github.com/n6g7/kpa/commit/6118b010d8da6e271009668450769aa4f1499a07))
* **extension:** show entry icons in the popup ([#261](https://github.com/n6g7/kpa/issues/261)) ([a8f58d9](https://github.com/n6g7/kpa/commit/a8f58d99fedc1f1aec9614f833ec97f981868331))
* list each entry's icon and serve custom icons ([#260](https://github.com/n6g7/kpa/issues/260)) ([d9fbb1b](https://github.com/n6g7/kpa/commit/d9fbb1bc18140af8d76f2fba77427bb606b27f35))
* lock with the Mac's screen, user switch and sleep ([#240](https://github.com/n6g7/kpa/issues/240)) ([eaea69d](https://github.com/n6g7/kpa/commit/eaea69de5373174effe4491fa2399f02b88e6f69))
* **macos:** ship kpa as an app bundle, kpa.app ([#276](https://github.com/n6g7/kpa/issues/276)) ([ba04cc1](https://github.com/n6g7/kpa/commit/ba04cc1b92b883d94aa24352d37c0ea2c9b59395))
* **nix:** wire the SSH agent and sign the package on macOS ([#250](https://github.com/n6g7/kpa/issues/250)) ([2765c0a](https://github.com/n6g7/kpa/commit/2765c0acd1f035e503de756c14ceb144e14c3291))
* **notify:** a desktop notification whenever kpa uses a secret ([#277](https://github.com/n6g7/kpa/issues/277)) ([17c37bd](https://github.com/n6g7/kpa/commit/17c37bd5fe2deb251b6e503fc29b4b7ba7d7046c))
* prompt on macOS with osascript and run as a launch agent ([#241](https://github.com/n6g7/kpa/issues/241)) ([bf12079](https://github.com/n6g7/kpa/commit/bf12079a2f520b8f92fdece4f329281e6f3bd01e))
* quick unlock on macOS with Touch ID ([#274](https://github.com/n6g7/kpa/issues/274)) ([64c0923](https://github.com/n6g7/kpa/commit/64c0923eaadb5905031c499cd26921611a456871))
* show kpa's lock state in the macOS menu bar ([#252](https://github.com/n6g7/kpa/issues/252)) ([f647139](https://github.com/n6g7/kpa/commit/f647139adbf1200d498bcbb2db169e38604eed32))
* **tray:** animate the macOS menu bar padlock ([#273](https://github.com/n6g7/kpa/issues/273)) ([0c2f289](https://github.com/n6g7/kpa/commit/0c2f2898dd6f0d7e86fe2be352398806c65fc3e1))
* **tray:** lock or unlock each database from the menu's top level ([#255](https://github.com/n6g7/kpa/issues/255)) ([e86bdb5](https://github.com/n6g7/kpa/commit/e86bdb5adf008a70f9610ff6d989d1221829eed5))


### Bug Fixes

* **auto-lock:** read the macOS display session under the lock ([#284](https://github.com/n6g7/kpa/issues/284)) ([c5046ba](https://github.com/n6g7/kpa/commit/c5046baaeb3513e0e1cee3c02c561cea5991be6e))
* **browser:** end a passkey choice of locked databases with a screen lock ([#305](https://github.com/n6g7/kpa/issues/305)) ([d97aae7](https://github.com/n6g7/kpa/commit/d97aae7bf2314c066bce6406a249ae68668bc29c))
* **ci:** fail the required check when a job never got a runner ([#272](https://github.com/n6g7/kpa/issues/272)) ([c045d3b](https://github.com/n6g7/kpa/commit/c045d3b37c870112615a155d96eaa7315321f5a3))
* **clipboard:** clear a Mac copy late when the main thread can't take the clear ([#292](https://github.com/n6g7/kpa/issues/292)) ([36c9122](https://github.com/n6g7/kpa/commit/36c9122db3334662438b8ef91c84cd1e9b0bd185))
* **control:** bound the icons answer with a budget ([#285](https://github.com/n6g7/kpa/issues/285)) ([2368489](https://github.com/n6g7/kpa/commit/2368489834f7c3f57fe97a56ecb860f708b8d109))
* **control:** name the icons an `icons` answer leaves out ([#304](https://github.com/n6g7/kpa/issues/304)) ([ecc95ce](https://github.com/n6g7/kpa/commit/ecc95ced69a7675ba4378d6e62a645db605a424c))
* **databases:** bound what a KDBX3 file's compressed attachments inflate to ([#306](https://github.com/n6g7/kpa/issues/306)) ([581849b](https://github.com/n6g7/kpa/commit/581849b7b1da043e06a76c68a4ab812ec6e56d07))
* **deps:** bump keepass to 0.15.5 so KDBX 3.1 attachments stay with their entries ([#269](https://github.com/n6g7/kpa/issues/269)) ([8a81136](https://github.com/n6g7/kpa/commit/8a81136c9ba7cd66af09b0e4768f122d5337aacf))
* **deps:** bump keepass to 0.18.9 so an edited entry's protected fields read right ([#297](https://github.com/n6g7/kpa/issues/297)) ([7d9f653](https://github.com/n6g7/kpa/commit/7d9f6537dbb86a8438b1f9807305ce9a96a612f8))
* **extension:** find the account field of a sign-in page that offers to create an account ([#294](https://github.com/n6g7/kpa/issues/294)) ([ecaeddb](https://github.com/n6g7/kpa/commit/ecaeddb0e2234931b2b0381792b8b4e49d814ea2))
* **extension:** see a field slotted under a hidden wrapper and a covered field in a frame ([#291](https://github.com/n6g7/kpa/issues/291)) ([a6b9e7b](https://github.com/n6g7/kpa/commit/a6b9e7b365b0ed57e4a75a74401515dcf5d8a1b1))
* **extension:** suggest Alt+Shift+K, and Command+Shift+K on a Mac ([#253](https://github.com/n6g7/kpa/issues/253)) ([9239a26](https://github.com/n6g7/kpa/commit/9239a26002ab935e5e64451a23b26613a1320c42))
* **icons:** a protected KP2A_URL field withholds the icon ([#283](https://github.com/n6g7/kpa/issues/283)) ([7e0b151](https://github.com/n6g7/kpa/commit/7e0b1511663ea51a15064a8078c9396c95cc2bc9))
* **icons:** bound the JPEG header walk ([#289](https://github.com/n6g7/kpa/issues/289)) ([710eb5f](https://github.com/n6g7/kpa/commit/710eb5f0898ea6b6b62acffc26d3c84696653a4d))
* **icons:** one more pixel between the menu bar icon's shackle and body ([#288](https://github.com/n6g7/kpa/issues/288)) ([f8dcf1a](https://github.com/n6g7/kpa/commit/f8dcf1a012aefa5eae2e25400cffca9edb1ead4c))
* **nix:** read the system from stdenv.hostPlatform ([#257](https://github.com/n6g7/kpa/issues/257)) ([14bf2d6](https://github.com/n6g7/kpa/commit/14bf2d66fd6060bda0d85e88b8680000a6cdfa1f))
* **notify:** decide a notification's detail at the last moment, and cap what reaches the screen ([#301](https://github.com/n6g7/kpa/issues/301)) ([680000a](https://github.com/n6g7/kpa/commit/680000a0336ce8df2417849e337283da72e57712))
* **notify:** drop the "kpa: " prefix from notification headlines ([#309](https://github.com/n6g7/kpa/issues/309)) ([6e9ef5f](https://github.com/n6g7/kpa/commit/6e9ef5f39c198a5136a9cac4d8b2d8073f1469d8))
* **prompt:** end a prompt program that answers and then lingers at its deadline or a lock ([#295](https://github.com/n6g7/kpa/issues/295)) ([15e5b13](https://github.com/n6g7/kpa/commit/15e5b13fe0698d498a2f692f828c65a5aad16e79))
* **prompt:** keep an unlock prompt up when its requester leaves ([#293](https://github.com/n6g7/kpa/issues/293)) ([4395c63](https://github.com/n6g7/kpa/commit/4395c63c6d008abb15aea41e8b9e2ee82527a03d))
* **prompt:** let a prompt program clean up before it is killed ([#246](https://github.com/n6g7/kpa/issues/246)) ([701f489](https://github.com/n6g7/kpa/commit/701f489b1a85339a8f7dbaaf0d359f033f3c2e21))
* **ssh-agent:** clear the stack after a private key's decode and signature ([#296](https://github.com/n6g7/kpa/issues/296)) ([c99f4f4](https://github.com/n6g7/kpa/commit/c99f4f4777eb968afe2593e2fb9b2b6b09dd8bda))
* **ssh-agent:** end an approval prompt when its requester leaves, whatever it sent before ([#300](https://github.com/n6g7/kpa/issues/300)) ([95abc5a](https://github.com/n6g7/kpa/commit/95abc5a9747b427396f6d8d11b20462d633a4d6d))
* **ssh-agent:** end approval and unlock prompts when the requester leaves ([#286](https://github.com/n6g7/kpa/issues/286)) ([6319b3a](https://github.com/n6g7/kpa/commit/6319b3acdd1c7a059bc257380f414c679feda19f))
* **ssh-agent:** wipe the whole block of a boxed private key on lock ([#271](https://github.com/n6g7/kpa/issues/271)) ([c73b6a4](https://github.com/n6g7/kpa/commit/c73b6a4456ac90d1ea3a97ed55d038d3685164d3))
* **ssh:** read plain known_hosts entries in linear time ([#282](https://github.com/n6g7/kpa/issues/282)) ([406c6ce](https://github.com/n6g7/kpa/commit/406c6cedb2608a2705c21a3168fc3dfe3de40e90))


### Performance Improvements

* **browser:** open each database once for the icons of a logins or search answer ([#299](https://github.com/n6g7/kpa/issues/299)) ([c780ca1](https://github.com/n6g7/kpa/commit/c780ca1e011911a857f4a622f51f00fd0c987e3d))

## [0.6.0](https://github.com/n6g7/kpa/compare/v0.5.0...v0.6.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* **config:** the top-level settings prompt and prompt_timeout are renamed password_prompt and password_prompt_timeout. A config that still has the old names is refused, with an error naming the keys there are, until it uses the new ones.

### Features

* **browser:** a requester that leaves ends its passkey prompt ([#217](https://github.com/n6g7/kpa/issues/217)) ([4ce3246](https://github.com/n6g7/kpa/commit/4ce3246d39ed2d4127f73245a07170fc61ef6624))
* **browser:** sign in with passkeys on the browser socket ([#216](https://github.com/n6g7/kpa/issues/216)) ([4cef4d9](https://github.com/n6g7/kpa/commit/4cef4d9ebf3ec228168ccd8db7a77da7b272448b))
* **browser:** unlock a locked database to sign in with its passkey ([#220](https://github.com/n6g7/kpa/issues/220)) ([379b05e](https://github.com/n6g7/kpa/commit/379b05e418dc9976d409f39af592f12fc0339c0d))
* **config:** name the password prompt's settings password_prompt and password_prompt_timeout ([#218](https://github.com/n6g7/kpa/issues/218)) ([6e268eb](https://github.com/n6g7/kpa/commit/6e268ebdf795da796b760277e11eb77c3039edf6))
* **extension:** sign in with passkeys from kpa ([#219](https://github.com/n6g7/kpa/issues/219)) ([a56d2d6](https://github.com/n6g7/kpa/commit/a56d2d690ade7e6b91b4b0a01a323cf7dfa7949e))
* **extension:** store the badge's switch as a setting ([#212](https://github.com/n6g7/kpa/issues/212)) ([7cdd384](https://github.com/n6g7/kpa/commit/7cdd384d5e85b3e95960fa79c8e4106bd126a71c))
* **passkeys:** answer a login page that waits for a passkey where a site sets autofill ([#224](https://github.com/n6g7/kpa/issues/224)) ([5d24eff](https://github.com/n6g7/kpa/commit/5d24effbbfa27f320810b54fba89c4dc320a95ca))
* **passkeys:** confirm per site: always, once or never ([#223](https://github.com/n6g7/kpa/issues/223)) ([1727e7d](https://github.com/n6g7/kpa/commit/1727e7d0f4ad1d5c1bfb96802960345087767829))
* **passkeys:** list the passkeys kpa finds with kpa passkeys ([#213](https://github.com/n6g7/kpa/issues/213)) ([231d2a5](https://github.com/n6g7/kpa/commit/231d2a51345aefdb4492244b974ec093cff645c4))


### Bug Fixes

* **extension:** check the document a fill's first injection reaches before sending the values ([#232](https://github.com/n6g7/kpa/issues/232)) ([24effb2](https://github.com/n6g7/kpa/commit/24effb25e64357b5428865e084856a18ffb0da71))
* **nix:** let the service write its cache under ProtectSystem=strict ([#222](https://github.com/n6g7/kpa/issues/222)) ([791e0d0](https://github.com/n6g7/kpa/commit/791e0d0339fcb52eae3e1a0218bb7b385010b537))
* **passkeys:** wipe the copies a sign-in makes of the credential id and user handle ([#227](https://github.com/n6g7/kpa/issues/227)) ([eb07c7e](https://github.com/n6g7/kpa/commit/eb07c7e729f49d8e7caf026e8be1920d5277fd73))
* **prompt:** read the terminal under the lock, and put back what prompts changed with the last one ([#233](https://github.com/n6g7/kpa/issues/233)) ([1b8908f](https://github.com/n6g7/kpa/commit/1b8908ff8a72b80bbd0a39a668814c32896cda9b))
* **prompt:** tell terminals apart by their own device, not the node they were opened through ([#230](https://github.com/n6g7/kpa/issues/230)) ([d576bed](https://github.com/n6g7/kpa/commit/d576bed77cffc09040b72d858ad6e89eb846aeee))
* **ssh-agent:** a bound connection signs a hostbound login only for its destination ([#231](https://github.com/n6g7/kpa/issues/231)) ([29c66c0](https://github.com/n6g7/kpa/commit/29c66c02620980a079dd299a9401dd814f14e2cc))
* **ssh-agent:** a forwarding claim counts whether or not its host key decodes ([#228](https://github.com/n6g7/kpa/issues/228)) ([43b7632](https://github.com/n6g7/kpa/commit/43b7632ccc9e39d21ec49ab4fb9e8901478c0ed4))
* **ssh:** warn at unlock of an override that matches no key ([#226](https://github.com/n6g7/kpa/issues/226)) ([44ae8ed](https://github.com/n6g7/kpa/commit/44ae8ed833adb955060949520365f3ced7bdd5b3))

## [0.5.0](https://github.com/n6g7/kpa/compare/v0.4.0...v0.5.0) (2026-12-06)


### Features

* **browser:** fill the fields of a login the extension picks ([#173](https://github.com/n6g7/kpa/issues/173)) ([4ddb9ee](https://github.com/n6g7/kpa/commit/4ddb9eec326dcab524d884056acfccee2dc5f15b))
* **browser:** relay the extension's requests through kpa-browser-host ([#172](https://github.com/n6g7/kpa/issues/172)) ([2c16b5b](https://github.com/n6g7/kpa/commit/2c16b5b0898cb327c9c997279f5f18ce635d2b56))
* **browser:** search every login by what the user types, and fill what it finds ([#187](https://github.com/n6g7/kpa/issues/187)) ([f489843](https://github.com/n6g7/kpa/commit/f48984354fc1cefb4b23dec15c3f8e29a50e3ddd))
* **browser:** serve logins to the browser extension on a socket of its own ([#170](https://github.com/n6g7/kpa/issues/170)) ([194224b](https://github.com/n6g7/kpa/commit/194224ba17dd86025b24dd4acdce0f326c36e7bb))
* **browser:** unlock a database from the popup ([#178](https://github.com/n6g7/kpa/issues/178)) ([e4bfdc4](https://github.com/n6g7/kpa/commit/e4bfdc4aaf75cfd670b44cf37e30d14d94e4a287))
* **browser:** write the host manifests of the installed browsers with kpa browser register ([#180](https://github.com/n6g7/kpa/issues/180)) ([61008eb](https://github.com/n6g7/kpa/commit/61008eb3b253113e44604a4c4b39d2794ff536c3))
* **cli:** print what kpa lock and kpa unlock did as text ([#204](https://github.com/n6g7/kpa/issues/204)) ([10c701e](https://github.com/n6g7/kpa/commit/10c701e9ffc71dbce691d69fd938397de02e09a8))
* draw kpa's icon and use it in the tray, the extension and the README ([#186](https://github.com/n6g7/kpa/issues/186)) ([7b2929a](https://github.com/n6g7/kpa/commit/7b2929a222a2f2d9262791cfb2d9c2d9d1969db9))
* **extension:** fill the fields of the login the popup picks ([#184](https://github.com/n6g7/kpa/issues/184)) ([ae76d62](https://github.com/n6g7/kpa/commit/ae76d625c8a666ab88328a8b9473798c2f47dfd0))
* **extension:** find and outline the fields a login would fill ([#175](https://github.com/n6g7/kpa/issues/175)) ([0c7f8ed](https://github.com/n6g7/kpa/commit/0c7f8ed1b73036d4ae0e45e3dd6d655b08b3fd02))
* **extension:** give the popup a hairline look, numbered Unlock lines and Esc ([#188](https://github.com/n6g7/kpa/issues/188)) ([8a64134](https://github.com/n6g7/kpa/commit/8a641348fc5b85188d6be45ef2d3a75f9a5b1765))
* **extension:** leave the field filled last focused, so Enter submits once the popup closes ([#193](https://github.com/n6g7/kpa/issues/193)) ([656bd18](https://github.com/n6g7/kpa/commit/656bd1865620d7bd7095d90ca8b875b724b1eb6e))
* **extension:** list a page's logins and unlock databases from a browser popup ([#174](https://github.com/n6g7/kpa/issues/174)) ([955d8f3](https://github.com/n6g7/kpa/commit/955d8f362a3b459557a0db182ca10a3f1f44975a))
* **extension:** search every entry from the popup ([#189](https://github.com/n6g7/kpa/issues/189)) ([d0f2756](https://github.com/n6g7/kpa/commit/d0f275699514385425d1b6df3945ca539a4bf431))
* **extension:** show the number of matching logins on the toolbar icon, once the user allows it ([#191](https://github.com/n6g7/kpa/issues/191)) ([e6b49c0](https://github.com/n6g7/kpa/commit/e6b49c0ec87e08920b5b1e701b8777ac608b6634))
* **extension:** suggest the login picked on the previous page first, for a sign-in over two pages ([#194](https://github.com/n6g7/kpa/issues/194)) ([f6a520f](https://github.com/n6g7/kpa/commit/f6a520f807530f45e8e7ed100ad237baaba59e33))
* **nix:** link the host manifests and the extension through services.kpa.browsers ([#183](https://github.com/n6g7/kpa/issues/183)) ([0a61950](https://github.com/n6g7/kpa/commit/0a619507a21d187d48df5c06a91d0a8a276ac9c6))


### Bug Fixes

* **browser:** check the browser socket's peer is the daemon's user before the host sends ([#208](https://github.com/n6g7/kpa/issues/208)) ([83cf578](https://github.com/n6g7/kpa/commit/83cf5788e1cee5244d89a01c50cb07d8adc31e21))
* **browser:** ignore events a page dispatches itself and coalesce badge refreshes per tab ([#207](https://github.com/n6g7/kpa/issues/207)) ([929d1d6](https://github.com/n6g7/kpa/commit/929d1d650353ac5fb6d29884a1dd380defe5acca))
* **browser:** read protected URLs in place and zeroize the host and scheme-less copies ([#202](https://github.com/n6g7/kpa/issues/202)) ([c7eeba4](https://github.com/n6g7/kpa/commit/c7eeba4753ac46d9e5ab59053b8f380795d03a0e))
* **databases:** cap Argon2 iterations times lanes, which the memory-pass ceiling leaves at an hour ([#206](https://github.com/n6g7/kpa/issues/206)) ([dcf7b46](https://github.com/n6g7/kpa/commit/dcf7b46dfba709e7ccb98f6e6da4842e66eb7238))
* **databases:** compare a digest of the vault at each freshness check, which a store through a dirty shared mapping does not move ([#201](https://github.com/n6g7/kpa/issues/201)) ([bb92f5e](https://github.com/n6g7/kpa/commit/bb92f5e64c98990f08f712f132d243bd6ff62c98))
* **extension:** find the fields of a page with SVG elements in Chromium, and log when the find script fails ([#195](https://github.com/n6g7/kpa/issues/195)) ([5db808c](https://github.com/n6g7/kpa/commit/5db808cebbfb22785606e83aeb8b4c00414b35b2))
* **extension:** give Firefox for Android a minimum of 142, where data_collection_permissions begins ([#196](https://github.com/n6g7/kpa/issues/196)) ([61e59c4](https://github.com/n6g7/kpa/commit/61e59c4f5bef3b4099a61a84c9522f60acdb6346))
* **prompt:** keep echo off until the last terminal prompt on a terminal ends ([#198](https://github.com/n6g7/kpa/issues/198)) ([8a9eaec](https://github.com/n6g7/kpa/commit/8a9eaec74de2a922769f59cca4b71d8f39c5aee7))
* **ssh-agent:** box the cached private keys so the map's growth leaves no seed behind ([#199](https://github.com/n6g7/kpa/issues/199)) ([c5adb4b](https://github.com/n6g7/kpa/commit/c5adb4b353b1a3d45d084f7496f81498781fd634))
* **ssh-agent:** decode the signature in the boxed-keys test the way ssh-key 0.7.0 does ([#205](https://github.com/n6g7/kpa/issues/205)) ([9cb5904](https://github.com/n6g7/kpa/commit/9cb590486d6e862ab666f21e18690475a96feb4e))
* **ssh-agent:** sign a forwarded login only if it is hostbound and names the destination ([#200](https://github.com/n6g7/kpa/issues/200)) ([79c46aa](https://github.com/n6g7/kpa/commit/79c46aac0008aa37b10cf6c5ffb971b059474e40))

## [0.4.0](https://github.com/n6g7/kpa/compare/v0.3.0...v0.4.0) (2026-11-29)


### ⚠ BREAKING CHANGES

* **copy:** name copyable fields by their exact key, and hand out entry values as shareable or derive-only ([#147](https://github.com/n6g7/kpa/issues/147))
* protocol version 2. A client or daemon of version 1 gets `version_mismatch`.

### Features

* add SSH agent approval and signing policy ([#59](https://github.com/n6g7/kpa/issues/59)) ([331b441](https://github.com/n6g7/kpa/commit/331b4417953458667cb32263a90acd018083fe31))
* add the SSH agent protocol layer ([#58](https://github.com/n6g7/kpa/issues/58)) ([58957d5](https://github.com/n6g7/kpa/commit/58957d56f2923ca356b97be2c66abf5e847bd45b))
* ask for the unlock password on a terminal the requester passes ([#90](https://github.com/n6g7/kpa/issues/90)) ([eaa0545](https://github.com/n6g7/kpa/commit/eaa0545c0d6a60d6cc107f96cc865397f7b19440))
* **auto_lock:** the front end that locks without a request ([#100](https://github.com/n6g7/kpa/issues/100)) ([c2183f1](https://github.com/n6g7/kpa/commit/c2183f1038e77fddad570f50dbb77c0591059231))
* **cli:** kpa pick ([#129](https://github.com/n6g7/kpa/issues/129)) ([efc66d4](https://github.com/n6g7/kpa/commit/efc66d4f188b35cf97e59baae91b5d08fe575dd0))
* **control:** kpa's own socket and the daemon's wiring on the core ([#103](https://github.com/n6g7/kpa/issues/103)) ([b5046bf](https://github.com/n6g7/kpa/commit/b5046bf21d3bfeeeff45f4529a4c9d71a63086f2))
* **control:** status reports whether a copy would land ([#127](https://github.com/n6g7/kpa/issues/127)) ([fe7a48b](https://github.com/n6g7/kpa/commit/fe7a48bade8e8d151c564d216a19296f273594ea))
* **databases:** the core that holds every database and what locks it ([#99](https://github.com/n6g7/kpa/issues/99)) ([2a526dc](https://github.com/n6g7/kpa/commit/2a526dc8208090eea01af64b645095085483471c))
* discover and serve SSH keys from vault attachments ([#57](https://github.com/n6g7/kpa/issues/57)) ([cee7525](https://github.com/n6g7/kpa/commit/cee7525ae40ebef049a4d9d21afb191e9407fbed))
* **hm-module:** wire services.kpa.sshAgent.enable ([#54](https://github.com/n6g7/kpa/issues/54)) ([44ef9dc](https://github.com/n6g7/kpa/commit/44ef9dc0d0c851a3a182069eaae8f06f09664d7e))
* **nix:** put kpa on PATH and bind a shell key to kpa pick ([#130](https://github.com/n6g7/kpa/issues/130)) ([d3fd5c7](https://github.com/n6g7/kpa/commit/d3fd5c7c6018448e7874df36c7dc1a524179c50c))
* **otp:** make codes from KeePass 2.x's TimeOtp-Secret seeds ([#163](https://github.com/n6g7/kpa/issues/163)) ([d192939](https://github.com/n6g7/kpa/commit/d192939b764f2da5b3db63ab2d289658573368aa))
* **output:** a Table that escapes its cells ([#81](https://github.com/n6g7/kpa/issues/81)) ([73628ae](https://github.com/n6g7/kpa/commit/73628ae1f8dd9a31e72b71337a18023fc84fd4ca))
* pass the unlock prompt's message via KPA_PROMPT_MESSAGE ([#56](https://github.com/n6g7/kpa/issues/56)) ([68fb3f4](https://github.com/n6g7/kpa/commit/68fb3f490b969a6f54c4d2adead2fe0bbac2e588))
* **prompt:** prompt programs get the data behind the message in KPA_PROMPT_DATA ([#118](https://github.com/n6g7/kpa/issues/118)) ([038ad46](https://github.com/n6g7/kpa/commit/038ad463434487e8f47719971e3189c18809a5e9))
* serve the SSH agent from the daemon ([#71](https://github.com/n6g7/kpa/issues/71)) ([c66c48f](https://github.com/n6g7/kpa/commit/c66c48f3a6c86b279ca53ae622df293b6fe075be))
* **ssh_agent:** agent socket loop ([#68](https://github.com/n6g7/kpa/issues/68)) ([c6595db](https://github.com/n6g7/kpa/commit/c6595db79f6ec4fcd3667bf1cdf562f426259c80))
* **ssh_agent:** key state and identity listing ([#69](https://github.com/n6g7/kpa/issues/69)) ([e26e61f](https://github.com/n6g7/kpa/commit/e26e61f1757a79d4346b45f6bbf90990fd773faa))
* **ssh_agent:** kpa ssh keys ([#77](https://github.com/n6g7/kpa/issues/77)) ([e27c750](https://github.com/n6g7/kpa/commit/e27c7508fd9869f885d48c94d6e3126fcf5a5fd9))
* **ssh_agent:** kpa ssh pending and kpa ssh approve ([#85](https://github.com/n6g7/kpa/issues/85)) ([db0d31c](https://github.com/n6g7/kpa/commit/db0d31cfb324e58606d3aa479fab04d0e1435094))
* **ssh_agent:** name the key in the sign log line, from config only ([#76](https://github.com/n6g7/kpa/issues/76)) ([aff6b73](https://github.com/n6g7/kpa/commit/aff6b73cf7c93daeaa89c917267c1afd40b5d113))
* **ssh_agent:** pending requests and approvals ([#78](https://github.com/n6g7/kpa/issues/78)) ([993a50e](https://github.com/n6g7/kpa/commit/993a50ecb1aebf3abd2ef93f610d713c3cf27931))
* **ssh_agent:** sign flow and approval ([#70](https://github.com/n6g7/kpa/issues/70)) ([e453d20](https://github.com/n6g7/kpa/commit/e453d20fc062dcb799bac0f8a62dae181605feb1))
* **ssh_agent:** tell a requester outside the desktop what to run ([#86](https://github.com/n6g7/kpa/issues/86)) ([45fd2b9](https://github.com/n6g7/kpa/commit/45fd2b974d8c22b05d1cdef7a07e973cd0593d09))
* **ssh_agent:** the agent on the core ([#105](https://github.com/n6g7/kpa/issues/105)) ([18922a0](https://github.com/n6g7/kpa/commit/18922a06991c895b6a24634d34e92afc8a5c4e62))
* **ssh_agent:** unlock on demand ([#79](https://github.com/n6g7/kpa/issues/79)) ([4efd450](https://github.com/n6g7/kpa/commit/4efd45052431f2d9b2a307167dd2f8336f0297e0))
* **ssh-agent:** a host a trusted CA certified is named by its certificate's principal ([#122](https://github.com/n6g7/kpa/issues/122)) ([28bdeb1](https://github.com/n6g7/kpa/commit/28bdeb11f364f4f8130dd888b8ec2dce9cfd35ce))
* **ssh-agent:** forwarded logins are approved per forwarding session ([#111](https://github.com/n6g7/kpa/issues/111)) ([285b668](https://github.com/n6g7/kpa/commit/285b668bd03ec930fd9c2d9a4624b4a6c8fe8073))
* **ssh-agent:** kpa ssh grants lists the signature approvals in force ([#114](https://github.com/n6g7/kpa/issues/114)) ([be9eecd](https://github.com/n6g7/kpa/commit/be9eecdb28e02bd40d9b9ee6d2926b839900b0f1))
* **ssh-agent:** kpa ssh grants shows host names, and --full shows every column ([#115](https://github.com/n6g7/kpa/issues/115)) ([0df001a](https://github.com/n6g7/kpa/commit/0df001add79473754a71bc243d62e2295398e6cc))
* **ssh-agent:** kpa ssh keys shows the name each key is served under ([#121](https://github.com/n6g7/kpa/issues/121)) ([2cd0779](https://github.com/n6g7/kpa/commit/2cd077934a37039effc61f9476a3f70d92c5b826))
* **ssh-agent:** the known_hosts files that name hosts are a setting ([#124](https://github.com/n6g7/kpa/issues/124)) ([1b79741](https://github.com/n6g7/kpa/commit/1b797419f9a9f2b259c2adf2150d3fb13d207a6b))
* **ssh-agent:** the prompt shows every host a forwarded login came through ([#125](https://github.com/n6g7/kpa/issues/125)) ([d7a8b3a](https://github.com/n6g7/kpa/commit/d7a8b3a308e23dce73525b30ac161531ddb815c0))
* **ssh-agent:** the sign log line names hosts as known_hosts does ([#120](https://github.com/n6g7/kpa/issues/120)) ([672e93c](https://github.com/n6g7/kpa/commit/672e93c428a5c182751cfcb68f2d8d235891c0d9))
* **ssh:** approvals and pending requests held per database and unlock ([#102](https://github.com/n6g7/kpa/issues/102)) ([a80f0f3](https://github.com/n6g7/kpa/commit/a80f0f3429f6135d5049f3a77d197e62b51d3e3c))
* **status:** print a coloured text view of each database's lock state ([#164](https://github.com/n6g7/kpa/issues/164)) ([698e747](https://github.com/n6g7/kpa/commit/698e7471f2c6f9becebb1c6077e85bdf82aad268))
* the daemon asks for the unlock password on the CLI's terminal ([#91](https://github.com/n6g7/kpa/issues/91)) ([eab38ae](https://github.com/n6g7/kpa/commit/eab38ae50e3e1b83d65b8e4656e49dc62cf586b0))
* **tray:** the tray on the core ([#104](https://github.com/n6g7/kpa/issues/104)) ([c939420](https://github.com/n6g7/kpa/commit/c939420dfe8ba2c79d08834e587120824fe7f13d))


### Bug Fixes

* **auto_lock:** accept logind's messages only from the connection that owns its name ([#107](https://github.com/n6g7/kpa/issues/107)) ([410c2a2](https://github.com/n6g7/kpa/commit/410c2a2a06e30f4126e359676d923c8fa108e5a4))
* **auto-lock:** hold the sleep inhibitor again after a watch lost mid-suspend ([#151](https://github.com/n6g7/kpa/issues/151)) ([e3aeab5](https://github.com/n6g7/kpa/commit/e3aeab559edbaa09e55cd3456a35644d3def389c))
* **auto-lock:** keep reading logind's connection while it is called ([#142](https://github.com/n6g7/kpa/issues/142)) ([cba4f09](https://github.com/n6g7/kpa/commit/cba4f09de16412ca9ead99af96a9823074fc57d6))
* **clipboard:** answer no paste once the unlock behind a copy is locked ([#148](https://github.com/n6g7/kpa/issues/148)) ([cd55ff3](https://github.com/n6g7/kpa/commit/cd55ff3a3cc31c41d493cda3ff97425cbe779c85))
* **control:** make the socket's I/O deadlines total ([#154](https://github.com/n6g7/kpa/issues/154)) ([43afd1b](https://github.com/n6g7/kpa/commit/43afd1b98facc13e6de0cebe99ffb98e08d8683f))
* **copy:** name copyable fields by their exact key, and hand out entry values as shareable or derive-only ([#147](https://github.com/n6g7/kpa/issues/147)) ([e4f0677](https://github.com/n6g7/kpa/commit/e4f06779e28557c4bbe21401b0ff87cf58a5125f))
* **copy:** never offer the entry's otp field, only the code made from it ([#143](https://github.com/n6g7/kpa/issues/143)) ([1f17791](https://github.com/n6g7/kpa/commit/1f17791ce4e996371870b736e2faef435724de4d))
* **databases:** count the time the machine sleeps toward the idle timeout ([#153](https://github.com/n6g7/kpa/issues/153)) ([039dd84](https://github.com/n6g7/kpa/commit/039dd846eabb3bddc0a7ccf2c65730b543419d32))
* **databases:** read KDBX3 and KDBX4 files only ([#144](https://github.com/n6g7/kpa/issues/144)) ([2a450de](https://github.com/n6g7/kpa/commit/2a450dee7c67438f43ca205dac276d1bdd4799f6))
* **databases:** read only regular files under a size ceiling ([#157](https://github.com/n6g7/kpa/issues/157)) ([95ceda0](https://github.com/n6g7/kpa/commit/95ceda0dd90e1d877477f6c61e02b7b9b628c985))
* **databases:** refuse key derivation above ceilings before it runs ([#158](https://github.com/n6g7/kpa/issues/158)) ([c83fd83](https://github.com/n6g7/kpa/commit/c83fd83500b4d4b9a5be7c14e0aa92a47c73c7f4))
* **databases:** stat a vault's file without the core's lock ([#108](https://github.com/n6g7/kpa/issues/108)) ([678abea](https://github.com/n6g7/kpa/commit/678abea36d60e676ef3160fc3389947e023caa21))
* find the compositor on each copy, with kpa's own clipboard client ([#62](https://github.com/n6g7/kpa/issues/62)) ([e0657dc](https://github.com/n6g7/kpa/commit/e0657dc579ca8f45b78da17dd921f757ea989a6a))
* give the default unlock prompt its message ([#72](https://github.com/n6g7/kpa/issues/72)) ([79663ed](https://github.com/n6g7/kpa/commit/79663edd56af980aa42d3f7ddc849571f026de43))
* **pick:** keep an entry's title off the field chooser's command line ([#146](https://github.com/n6g7/kpa/issues/146)) ([1d864d3](https://github.com/n6g7/kpa/commit/1d864d3baded826c84a09d23c618114c18691f61))
* **pick:** write the copied field's name quoted and escaped like the title ([#150](https://github.com/n6g7/kpa/issues/150)) ([4758fe2](https://github.com/n6g7/kpa/commit/4758fe2cdac1885db43731bba171e90b519cb034))
* **ssh-agent:** a host that presents a certificate binds by the key it certifies ([#119](https://github.com/n6g7/kpa/issues/119)) ([593e7e3](https://github.com/n6g7/kpa/commit/593e7e3b9a96fc9d912b6bc65bc7adff15afc4bd))
* **ssh-agent:** escape a host's name once in the prompt ([#177](https://github.com/n6g7/kpa/issues/177)) ([4de9168](https://github.com/n6g7/kpa/commit/4de9168f6e41285c9b7b949ebf1acca989b4f94b))
* **ssh-agent:** keep a connection forwarded once its first bind claims it ([#141](https://github.com/n6g7/kpa/issues/141)) ([14e79c1](https://github.com/n6g7/kpa/commit/14e79c1d8862935b008da6612096b78ab43f9d6e))
* **ssh-agent:** name a key as the unlocked database does once it is unlocked ([#116](https://github.com/n6g7/kpa/issues/116)) ([103d764](https://github.com/n6g7/kpa/commit/103d7647b98a0b67a1012125eaf5f8f19b362c32))
* **ssh-agent:** quote a prompt's key name and namespace and escape what a login's user can carry ([#145](https://github.com/n6g7/kpa/issues/145)) ([f599d27](https://github.com/n6g7/kpa/commit/f599d27a5f9fd997f7973c5280ab20b0655f0d3c))
* **ssh-agent:** show a pending request's user and namespace the way the prompt does ([#166](https://github.com/n6g7/kpa/issues/166)) ([91fcc0b](https://github.com/n6g7/kpa/commit/91fcc0ba2cb8a1b2d04f9020706b649e1e5bb1df))
* **ssh-agent:** write a host's name into the prompt only in the characters of a host name ([#167](https://github.com/n6g7/kpa/issues/167)) ([818cec2](https://github.com/n6g7/kpa/commit/818cec2f403cf11aa7b9f8489a37505789855e4b))
* **ssh:** skip an RSA key over OpenSSH's largest modulus ([#169](https://github.com/n6g7/kpa/issues/169)) ([75ff3e8](https://github.com/n6g7/kpa/commit/75ff3e84cfd9b8af114acb007fe7634405fdd4cc))
* **totp:** make no code for a period or digit count the code library can't take ([#152](https://github.com/n6g7/kpa/issues/152)) ([e6bbf47](https://github.com/n6g7/kpa/commit/e6bbf476a170288feb7009058000dbcd5cf31a39))

## [0.3.0](https://github.com/n6g7/kpa/compare/v0.2.0...v0.3.0) (2026-11-12)


### Features

* accept the master password in an unlock request ([#40](https://github.com/n6g7/kpa/issues/40)) ([4e47bbb](https://github.com/n6g7/kpa/commit/4e47bbb6218dd3aa97759cd09a494f815ac1eebc))
* bound password prompts with a timeout and locks ([#39](https://github.com/n6g7/kpa/issues/39)) ([ad5872e](https://github.com/n6g7/kpa/commit/ad5872eb2c6e1324cd1f508778b0857338a4b13b))
* gate copy on origin and the desk's active, unlocked state ([#47](https://github.com/n6g7/kpa/issues/47)) ([25adbae](https://github.com/n6g7/kpa/commit/25adbaeb913ef06c69f8abca32319195893f25d9))
* read the master password from the terminal when there's no display ([#48](https://github.com/n6g7/kpa/issues/48)) ([29dfff5](https://github.com/n6g7/kpa/commit/29dfff55729207cdbee60b2d367406dfe81ad771))
* refuse on-screen prompts for unlocks from outside the desktop ([#41](https://github.com/n6g7/kpa/issues/41)) ([bc17bcb](https://github.com/n6g7/kpa/commit/bc17bcb5df628ae13fc97ede9e0a10e4454b448a))


### Bug Fixes

* don't log "unlocked" when the database was already unlocked ([#43](https://github.com/n6g7/kpa/issues/43)) ([7c6f81c](https://github.com/n6g7/kpa/commit/7c6f81c1c1223c7ca5a1fd83ae6c88ee36b7bc2d))
* mark every kpa process non-dumpable before dispatch ([#52](https://github.com/n6g7/kpa/issues/52)) ([ff9f38d](https://github.com/n6g7/kpa/commit/ff9f38d48b76bb8b324c7f96999589e67deea9d7))
* stop build.rs rerunning on every build in git worktrees ([#50](https://github.com/n6g7/kpa/issues/50)) ([4ff296b](https://github.com/n6g7/kpa/commit/4ff296be60d95e9f34aae0d400d6564e55874655))
* zeroize the CLI's outbound request buffer ([#53](https://github.com/n6g7/kpa/issues/53)) ([118a1cb](https://github.com/n6g7/kpa/commit/118a1cbdee72b4fdf282afe5ed51a4419d75eb74))

## [0.2.0](https://github.com/n6g7/kpa/compare/v0.1.0...v0.2.0) (2026-11-08)


### Features

* copy and list totp codes ([#33](https://github.com/n6g7/kpa/issues/33)) ([df7ed4c](https://github.com/n6g7/kpa/commit/df7ed4ce4249a0777d16bec15eee457119a6e286))
* let copy address custom fields ([#35](https://github.com/n6g7/kpa/issues/35)) ([108888e](https://github.com/n6g7/kpa/commit/108888e100d3f92a5834dfd0e2f795600467b565))
* list reports each entry's copyable field names ([#32](https://github.com/n6g7/kpa/issues/32)) ([844c5d8](https://github.com/n6g7/kpa/commit/844c5d883e322b81a4a2bd9e0bf8ae0ec48e27fb))


### Bug Fixes

* log an operation before sending its reply ([#37](https://github.com/n6g7/kpa/issues/37)) ([464cbb0](https://github.com/n6g7/kpa/commit/464cbb07793ce2ce50cca342eca7f57c954174cf))
* register the tray whenever a watcher is or becomes available ([#31](https://github.com/n6g7/kpa/issues/31)) ([78ac3af](https://github.com/n6g7/kpa/commit/78ac3afca89b5f5c7c1b0b160b126e120f8e1ebf))
* report the commit in kpa version on release builds too ([#28](https://github.com/n6g7/kpa/issues/28)) ([51f4204](https://github.com/n6g7/kpa/commit/51f42041bfb1352f1c8ca1c34074a67183d33a69))

## 0.1.0 (2026-11-07)


### Features

* add a ksni-based tray (StatusNotifierItem) ([#15](https://github.com/n6g7/kpa/issues/15)) ([7c8ca6b](https://github.com/n6g7/kpa/commit/7c8ca6bea5c3bb3c9f03d6ecdd3b4d728626b772))
* Add a Nix package output and a home-manager module ([#14](https://github.com/n6g7/kpa/issues/14)) ([3420966](https://github.com/n6g7/kpa/commit/3420966cdabcdadd81d155c9f9453180c615407f))
* add a version command reporting the build's git ref ([#10](https://github.com/n6g7/kpa/issues/10)) ([bc28c6d](https://github.com/n6g7/kpa/commit/bc28c6d63583666b926a6bf2ab026b32019bb243))
* **fuzz:** add a cargo-fuzz harness for request decoding ([#16](https://github.com/n6g7/kpa/issues/16)) ([5eb07bb](https://github.com/n6g7/kpa/commit/5eb07bb3d47a717dbb84f5fb8bd1b35c60e9e092))
* have kpa version report the daemon's version too ([#25](https://github.com/n6g7/kpa/issues/25)) ([95c640f](https://github.com/n6g7/kpa/commit/95c640ff4376b073f5e7b353bc3cbe02da2466fa))
* log at four levels to stderr, with journald priorities ([#20](https://github.com/n6g7/kpa/issues/20)) ([b4307cc](https://github.com/n6g7/kpa/commit/b4307cc031e21f71395dcaba6d790e17007f387b))
* **nix:** sandbox the home-manager module's systemd service by default ([#19](https://github.com/n6g7/kpa/issues/19)) ([2a65d66](https://github.com/n6g7/kpa/commit/2a65d6679ca08b39245a919ea413456834ff0774))
* show the built commit in kpa version for untagged/Nix builds ([#21](https://github.com/n6g7/kpa/issues/21)) ([93174f1](https://github.com/n6g7/kpa/commit/93174f1e6aa30f2405da7f065c70ef836a2873bc))


### Bug Fixes

* **ci:** drop the "kpa-" component prefix from release-please tags ([#13](https://github.com/n6g7/kpa/issues/13)) ([cbc5965](https://github.com/n6g7/kpa/commit/cbc59652ecd4c58cfa05f5fdca75754177d2bfcc))
* **clip:** end a clipboard offer when its database locks ([#18](https://github.com/n6g7/kpa/issues/18)) ([6c0b0ca](https://github.com/n6g7/kpa/commit/6c0b0caa0a96d15d2337356f2011927086320ffb))
* end a database's clipboard offer when the freshness guard drops it ([#24](https://github.com/n6g7/kpa/issues/24)) ([779aad1](https://github.com/n6g7/kpa/commit/779aad181a5b61fe305e70b5488c3160a5d38f13))
* give the unlock prompt its own stderr ([#23](https://github.com/n6g7/kpa/issues/23)) ([79df079](https://github.com/n6g7/kpa/commit/79df079b219d71f91574ce4bf429ac1189414016))
