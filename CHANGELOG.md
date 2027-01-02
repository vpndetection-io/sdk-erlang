# Changelog

What each release changed for you, newest first. Each line is a commit's summary, linked to its full description and diff. Releases before 3.3.2 are described by their release commits.

## 4.8.0 - 2027-01-02

### Features

- Read and check the possible values of a database column ([`087a65f`](https://github.com/vpndetection-io/sdk-erlang/commit/087a65f7672132a45d8f585115a90b8594708ffb))
- Recognize 13 more crawler signatures with allow_bots ([`89e2587`](https://github.com/vpndetection-io/sdk-erlang/commit/89e2587fb2548d288d57d0b4c90a6013569c3122))

### Fixes

- Ignore empty alternatives in a block condition ([`6d1369a`](https://github.com/vpndetection-io/sdk-erlang/commit/6d1369aef3d363d1c023fcee1d8f3fc92759cf5b))
- Reject signed octets in IPv4-mapped addresses ([`1df10f8`](https://github.com/vpndetection-io/sdk-erlang/commit/1df10f817ec5dfc6760c5b74131773942ab220e7))
- Keep visitor text out of batch errors the client builds ([`988396a`](https://github.com/vpndetection-io/sdk-erlang/commit/988396a408c65eb6dc965f8fdc99bfb848aaabac))
- Leave a custom httpc profile to its owner after inets restarts ([`26f1579`](https://github.com/vpndetection-io/sdk-erlang/commit/26f1579d9ee214b256f390537346e0a644123348))
- Warn once when you set api_key to an empty or blank string ([`da651cd`](https://github.com/vpndetection-io/sdk-erlang/commit/da651cd932eacdf02d20d7f6aec0a86be3791bed))
- Reject ambiguous logins in base URLs with a custom transport ([`f26dd52`](https://github.com/vpndetection-io/sdk-erlang/commit/f26dd52e25136eac3b5acf41d5b0694df1540006))
- Stop polling when the next attempt would reach device code expiry ([`9894c26`](https://github.com/vpndetection-io/sdk-erlang/commit/9894c26026a74576deddf483b6b094b2d5d659ec))
- Reject HTTP logins without both slashes after the scheme ([`c7769ab`](https://github.com/vpndetection-io/sdk-erlang/commit/c7769ab7a841bb35c4ef23f88f19725fc16e5da4))
- Keep request details out of worker and User-Agent errors ([`52da364`](https://github.com/vpndetection-io/sdk-erlang/commit/52da3649e5a0a49de8ac814b27303ee671f532b5))
- Keep simultaneous downloads to one path separate ([`1f666f6`](https://github.com/vpndetection-io/sdk-erlang/commit/1f666f675fa6e2f546f96bd63b6389294b08f9e9))
- Report a transport failure by name without printing its request ([`a2cb4e4`](https://github.com/vpndetection-io/sdk-erlang/commit/a2cb4e43c645f3dd9dc77fae9602bb05c3a71052))

## 4.7.2 - 2026-12-29

### Features

- Middleware: recognize three more crawlers ([`c6b407e`](https://github.com/vpndetection-io/sdk-erlang/commit/c6b407e2ad2bcd52c610ca5aeefa208bd7ed6f4c))

### Fixes

- Middleware: read a visitor's address a proxy wrote with its port ([`86f3730`](https://github.com/vpndetection-io/sdk-erlang/commit/86f373020382d044250a7026f8a2a7eab050251a))
- Refuse a base URL with an @ past its host ([`38cbfd3`](https://github.com/vpndetection-io/sdk-erlang/commit/38cbfd39ff512f5b936fc5254bd885916c391fa9))

## 4.7.1 - 2026-12-28

### Fixes

- Stop clients built at once from waiting on each other ([`bcd6be6`](https://github.com/vpndetection-io/sdk-erlang/commit/bcd6be61c221a779936990ea0fc498b676e85e4c))
- Keep a client working after inets restarts when several were built at once ([`cc61bdd`](https://github.com/vpndetection-io/sdk-erlang/commit/cc61bddb3294fa8e917afbaeef5af895e782dd87))

## 4.7.0 - 2026-12-28

### Features

- Say how a residential or mobile proxy matched ([`22fd98b`](https://github.com/vpndetection-io/sdk-erlang/commit/22fd98b9646d91b0376f8ebd7358926e6b1dab0e))
- Middleware: recognize five more crawlers ([`918265e`](https://github.com/vpndetection-io/sdk-erlang/commit/918265e10b404f353a6043cd971b5bacc2fe395a))

### Fixes

- Keep over-long batch lines from failing the addresses sent with them ([`3be985b`](https://github.com/vpndetection-io/sdk-erlang/commit/3be985b689bb9c613385cf7c01a3275c19154a39))
- Send the API key, not a base URL's login, on every API request ([`e4d7a32`](https://github.com/vpndetection-io/sdk-erlang/commit/e4d7a3270062533b3f4795aace4b977ea1e459cf))
- Refuse a download link that is no whole http(s) URL ([`2db9daa`](https://github.com/vpndetection-io/sdk-erlang/commit/2db9daad4688cdbfe118bdf71a06293f64aeeded))
- Keep a base URL's host when its path holds an @ ([`da78612`](https://github.com/vpndetection-io/sdk-erlang/commit/da786129b1a0fb91d11d83d3a694b6f320cafbf8))
- Refuse a base URL or link whose port is past 65535 ([`e491e66`](https://github.com/vpndetection-io/sdk-erlang/commit/e491e66cbd4a12e2fa560c650d05dc39a67f1241))
- Recover after inets restarts, and keep your httpc profile's proxy ([`4ef6b18`](https://github.com/vpndetection-io/sdk-erlang/commit/4ef6b18da22c4da5b045f9f15814c9ba89ca0b3f))

## 4.6.1 - 2026-12-27

### Features

- Middleware: recognize 4 more crawlers ([`8aa0478`](https://github.com/vpndetection-io/sdk-erlang/commit/8aa04781403105a38e9d916673a1c3c47fdf90e0))

### Fixes

- Middleware: log a 404 as a wrong base URL ([`9f23a0a`](https://github.com/vpndetection-io/sdk-erlang/commit/9f23a0a27098aec91459273bda1760f14ce59c0b))
- Keep a base URL's user and password out of printed clients and sign-in links ([`3c05fda`](https://github.com/vpndetection-io/sdk-erlang/commit/3c05fdab00d8aa6d82d969cd0bfc722ad3400934))

## 4.6.0 - 2026-12-26

### Features

- Middleware: say when a crawler's agent was withheld from the lookup ([`00b5566`](https://github.com/vpndetection-io/sdk-erlang/commit/00b5566319119f48ee84a2fd2bc46f426aa22387))
- Middleware: recognize 8 more crawlers ([`ac78899`](https://github.com/vpndetection-io/sdk-erlang/commit/ac78899ef29821bc8fb9c21c9ebfbd343b020d2c))

### Fixes

- Keep the API key out of the error when inets is stopped ([`f170ccc`](https://github.com/vpndetection-io/sdk-erlang/commit/f170ccc32e9509c4e5f3a821deef3f2e98b0026b))
- Look up again after inets restarts, and name a crash in httpc without its stack ([`c1f552a`](https://github.com/vpndetection-io/sdk-erlang/commit/c1f552ac579849647308db340f4fcc1bd7180868))
- Refuse a lookup answer holding null inside a detail ([`32429eb`](https://github.com/vpndetection-io/sdk-erlang/commit/32429ebeaf9e558e8fe28c3169c877ce715a8e88))

## 4.5.0 - 2026-12-25

### Features

- Middleware: recognize 7 more crawlers ([`04da9bb`](https://github.com/vpndetection-io/sdk-erlang/commit/04da9bb9d98f454ea6887f6115026abf5cc9820c))

### Fixes

- Refuse text that is no IP address in lookup, before anything is sent ([`d39164f`](https://github.com/vpndetection-io/sdk-erlang/commit/d39164f1b6233c4129ad104fab02d908f2c556f0))
- Keep a middleware core working across hot code upgrades ([`74ee5c0`](https://github.com/vpndetection-io/sdk-erlang/commit/74ee5c0e6ff2809ac0ecf0ef66f9c7504b90e5d0))
- Refuse options that are no map without printing them ([`63f6b47`](https://github.com/vpndetection-io/sdk-erlang/commit/63f6b47fe2297be0aba49d71efd48226410b4b60))
- Refuse a lookup answer holding null for a flag, a detail or a list ([`98304f2`](https://github.com/vpndetection-io/sdk-erlang/commit/98304f216ffd1002eccc5ae6e5f2c547f64e329a))

## 4.4.0 - 2026-12-24

### Features

- Middleware: allow_bots sends the User-Agent of 8 more named crawlers ([`841c98d`](https://github.com/vpndetection-io/sdk-erlang/commit/841c98d6f331b8e451b1c025781dfc73cbe3d3c7))
- Middleware: allowBots sends the User-Agent of 14 more named crawlers ([`276d4d6`](https://github.com/vpndetection-io/sdk-erlang/commit/276d4d633b26ecbee7c8c34b4c034228015bc0ef))

### Fixes

- Middleware: log a lookup that fails, and a key that was never set ([`02a1c90`](https://github.com/vpndetection-io/sdk-erlang/commit/02a1c9040d8c9b954737cbeaed0e6a44210e74fd))
- Keep the API key out of logs and crash reports ([`45c6126`](https://github.com/vpndetection-io/sdk-erlang/commit/45c61267909d3d3c62e4a11fd9d0e7b33030d40f))
- Middleware: allow_bots sends no more of an agent than the API reads ([`58d34ac`](https://github.com/vpndetection-io/sdk-erlang/commit/58d34ac55675be404b8fdfa5f229d72dee306334))
- Bogons: a bare number, two octets or a signed octet is no address ([`b08c80e`](https://github.com/vpndetection-io/sdk-erlang/commit/b08c80ed06275f1209d19afb7467959bd9c776b1))
- Middleware: report a misspelled bound operator by its path ([`e7b1694`](https://github.com/vpndetection-io/sdk-erlang/commit/e7b169475ee3e1ab4f90f0ab4c7e6786cff9220d))
- Keep within the connection cap of an httpc profile your application started ([`3fa2f73`](https://github.com/vpndetection-io/sdk-erlang/commit/3fa2f73765c8d82a0efe04fc4dc5eacfc7649c77))
- Download link: honor timeout_ms; a transfer refuses it ([`27e51dc`](https://github.com/vpndetection-io/sdk-erlang/commit/27e51dc77bab7f1fb2d660f2eb6a6448fe8f815e))
- Retry a download redirect that carries no link ([`c687dc5`](https://github.com/vpndetection-io/sdk-erlang/commit/c687dc5b01a4c1ccb616c3aca781fb8bc251d71e))

## 4.3.3 - 2026-12-22

### Fixes

- Middleware: an unset client with no api_key beside it warns ([`dfa2c3b`](https://github.com/vpndetection-io/sdk-erlang/commit/dfa2c3b43edbae2c3f9fd9411f00df27b2a1effe))
- Middleware: a visitor's text stays out of the log and the crawler record ([`31d85e5`](https://github.com/vpndetection-io/sdk-erlang/commit/31d85e56c007c8fc6f3b7bd9f4f6ce3a66812f2c))
- Middleware: a null api_key warns that no key is set ([`f1d9c35`](https://github.com/vpndetection-io/sdk-erlang/commit/f1d9c35b5ed3790c0ccbaf88d6c735050a33335d))
- Batch: bytes that are not UTF-8 fail no other address ([`97a37f2`](https://github.com/vpndetection-io/sdk-erlang/commit/97a37f25e2ad528ba91909ed04637ffea79cfb02))
- Device poll: a fractional expires_in waits whole milliseconds ([`d1e0374`](https://github.com/vpndetection-io/sdk-erlang/commit/d1e03741120dec905905426e0f98cf128c2e917c))
- A request never waits for another caller's answer ([`028d4be`](https://github.com/vpndetection-io/sdk-erlang/commit/028d4bedf34a55beffa3f5cc79a6e17cb9799dd9))
- Middleware: a header that is not UTF-8 no longer fails the request ([`acedb14`](https://github.com/vpndetection-io/sdk-erlang/commit/acedb14a63bd0c00fdb2137dee37b05d9b36360e))

## 4.3.2 - 2026-12-22

### Features

- Crawler terms: six more bots ([`7d64df1`](https://github.com/vpndetection-io/sdk-erlang/commit/7d64df1d06864612a96a80af9f41e143eb34d386))
- Crawler terms: six more bots ([`10f8bc8`](https://github.com/vpndetection-io/sdk-erlang/commit/10f8bc876020c9e20e5006ae3a4e0c1e866343d7))
- Crawler terms: seven more bots ([`7a4a0c1`](https://github.com/vpndetection-io/sdk-erlang/commit/7a4a0c1611234949350860ffc06aa94a0cd6b589))

### Fixes

- Spec 2026.12.22: the ISP proxy confidence levels reworded ([`db2cf7d`](https://github.com/vpndetection-io/sdk-erlang/commit/db2cf7d3e6dd357d9322a6c4bbf11f11906cd824))
- Middleware: warn of a non-public client address once, whatever the address ([`28d6243`](https://github.com/vpndetection-io/sdk-erlang/commit/28d6243a1b21f60744d9d660400c359f075fa2dd))
- Bogons: judge a zoned IPv6 address without its zone ([`466354f`](https://github.com/vpndetection-io/sdk-erlang/commit/466354f3d0a67be769554095251927aee92350a1))

## 4.3.1 - 2026-12-18

### Features

- Crawler terms: Adyen and AlertSite ([`f6092b1`](https://github.com/vpndetection-io/sdk-erlang/commit/f6092b1d99d6358f34de26329ec7f88dafee0951))

### Fixes

- Middleware: an unset timeout_ms or retries is the default, a bad one is refused ([`92db783`](https://github.com/vpndetection-io/sdk-erlang/commit/92db783fd541d9156652e45381fcc3891d173cda))
- Selectors: refuse an xff depth that is no count ([`4df3354`](https://github.com/vpndetection-io/sdk-erlang/commit/4df3354bd69bf7c89c3d7aece304973a5aa7a779))
- Middleware: warn of an empty api_key, as of a false or nil one ([`8a8f51f`](https://github.com/vpndetection-io/sdk-erlang/commit/8a8f51f9f96a42f73c061a6922bfc295c48b8efb))
- Middleware: warn of a bound operator that is misspelled, naming the nearest ([`b1c7ccd`](https://github.com/vpndetection-io/sdk-erlang/commit/b1c7ccd9934123f30e0661edca32c74461e2fa41))

## 4.3.0 - 2026-12-17

### Features

- Middleware: allow_bots sends the agents of 5 more crawlers ([`9813539`](https://github.com/vpndetection-io/sdk-erlang/commit/98135397d3a98f8949c9f4d635ecc98acbece441))
- Middleware: allow_bots sends the agents of 5 more crawlers ([`c508f41`](https://github.com/vpndetection-io/sdk-erlang/commit/c508f41fce09876c8c4073a384ce4ad79ae5de10))
- Middleware: allow_bots sends the agents of 9 more crawlers ([`1a4b1d3`](https://github.com/vpndetection-io/sdk-erlang/commit/1a4b1d3d1dda3b1b6dba404f2ae1048445693f57))
- Middleware: allow_bots sends the agents of 7 more crawlers ([`ca4cb6a`](https://github.com/vpndetection-io/sdk-erlang/commit/ca4cb6a01e44dbe25853bb21bf768cf7c04c993f))
- Middleware: allow_bots sends the agents of 4 more crawlers ([`99f50a5`](https://github.com/vpndetection-io/sdk-erlang/commit/99f50a549f5d4538d12f4adac7fc5e5001e8a94b))
- Middleware: allow_bots sends the agents of 5 more crawlers ([`782bbbb`](https://github.com/vpndetection-io/sdk-erlang/commit/782bbbb4ce71b2de1bf5a63f82713fcc2c092e79))
- Crawler terms: daum/ and www.deadlinkchecker.com ([`ad246d4`](https://github.com/vpndetection-io/sdk-erlang/commit/ad246d46f7c790aa368de4d13231dfeeb407da78))
- Crawler terms: nine more bots ([`0e2085d`](https://github.com/vpndetection-io/sdk-erlang/commit/0e2085ddd7bf5975d532dac443ed8ef075b0c5f0))
- Crawler terms: four more bots ([`a9d56bc`](https://github.com/vpndetection-io/sdk-erlang/commit/a9d56bc4afe9d9eeda085b3a076731643ccc6d34))

### Fixes

- Cache: one entry for every spelling of an IPv6 address ([`f7afd25`](https://github.com/vpndetection-io/sdk-erlang/commit/f7afd259009736c64248850519abff136aef7b29))
- Spec 2026.12.14: an ISP proxy's medium confidence names no confirmed seller ([`0c8625d`](https://github.com/vpndetection-io/sdk-erlang/commit/0c8625d6718ce033dc1d37665ce42ecfcce18d99))
- Spec 2026.12.14.3: a paid plan answers its own fields ([`9746b8e`](https://github.com/vpndetection-io/sdk-erlang/commit/9746b8ec9fb42f8d574f496be8f0bb56bfb1a2d0))
- Capped answer: say the organization's quota is used up ([`e7c6d66`](https://github.com/vpndetection-io/sdk-erlang/commit/e7c6d6654c5178400d1d86deafab05d52068c226))
- Middleware: refuse a bound whose limit is no number ([`ae1a625`](https://github.com/vpndetection-io/sdk-erlang/commit/ae1a6254599aa3fe6c7ecec6fa2bc809f05e6f94))
- Middleware: refuse an ip_selector or on_warn that cannot be called ([`e201542`](https://github.com/vpndetection-io/sdk-erlang/commit/e2015424e5b6b7d39bd054ead013561a0e835f82))

## 4.2.0 - 2026-12-08

### Features

- Middleware: warn of an option it does not read, naming the nearest one ([`3bea0fb`](https://github.com/vpndetection-io/sdk-erlang/commit/3bea0fb5994452e15391271a5b7dc25c45064251))
- Middleware: allow_bots sends the agents of 36 more crawlers ([`4da9809`](https://github.com/vpndetection-io/sdk-erlang/commit/4da9809ac0dc1dac04041017ce68a9fc42531f02))

### Fixes

- Spec 2026.12.05.2: a proxy flag turns false 90 days after the last sighting ([`8a83ad1`](https://github.com/vpndetection-io/sdk-erlang/commit/8a83ad12438a1baa6322f1c5eb41f0c3dc6e635d))
- Spec 2026.12.06: a public proxy flag turns false 90 days after the last sighting ([`b45ea55`](https://github.com/vpndetection-io/sdk-erlang/commit/b45ea5565a57ef50f33fba3797cc8f664b260c24))

## 4.1.0 - 2026-12-05

### Features

- ISP Proxy IP: is_ispproxy and ispproxy on every answer ([`3547919`](https://github.com/vpndetection-io/sdk-erlang/commit/35479199f288e4e0babed6d3139828e1a03a7e95))
- Middleware: log a spent quota (429 quota_exceeded) once a minute ([`29a69e7`](https://github.com/vpndetection-io/sdk-erlang/commit/29a69e714efd8679e6e1d40b4ed51cea3d58da3a))

## 4.0.0 - 2026-11-29

### Breaking changes

- Raise quota_exceeded on a capped answer, with the basics as its result ([`70a4024`](https://github.com/vpndetection-io/sdk-erlang/commit/70a40241d3bc1381bffe4e1b800b6f7250b8d0bb))
- Read is_vpn and the AS's type as absent, and drop trial_expired and vpn.method ([`998705d`](https://github.com/vpndetection-io/sdk-erlang/commit/998705d881b6a5b159f3568c1143cde135c3403f))
- Middleware: a capped lookup fails open, logged at most once a minute ([`fc75753`](https://github.com/vpndetection-io/sdk-erlang/commit/fc7575359919c3596bc876c085c44433c0fd4dd7))

### Fixes

- Re-pin the spec to 2026.11.29 ([`3801d5b`](https://github.com/vpndetection-io/sdk-erlang/commit/3801d5bd184823a33a488fdd8df2e56b573d693d))

## 3.23.0 - 2026-11-29

### Features

- Read a free key's answer past its day's full answers: it has no is_vpn ([`9165998`](https://github.com/vpndetection-io/sdk-erlang/commit/916599870609a10337eafdbdd2634eb7feb67cf2))

### Fixes

- Re-pin the spec to 2026.11.28 ([`0a89d4f`](https://github.com/vpndetection-io/sdk-erlang/commit/0a89d4f32042332b720c159319cfca98aae94776))

## 3.22.1 - 2026-11-28

### Fixes

- Re-pin the spec to 2026.11.27 ([`4d1da24`](https://github.com/vpndetection-io/sdk-erlang/commit/4d1da24f2795ea7eb65023696d4bbb06fe41af30))
- Middleware: a bogon's answer reports no missing member ([`d674be9`](https://github.com/vpndetection-io/sdk-erlang/commit/d674be97941116ddff4b522657069366ccf80f13))

## 3.22.0 - 2026-11-27

### Features

- Read a keyless answer without the AS's type, and report a condition on it by its path ([`85f90af`](https://github.com/vpndetection-io/sdk-erlang/commit/85f90af2ef40953502cc326dfad7cd3bcf453db3))

## 3.21.1 - 2026-11-26

### Fixes

- Middleware: a condition on the verdict is no plan gap for a request that sent no agent ([`b40ff56`](https://github.com/vpndetection-io/sdk-erlang/commit/b40ff5605e650ebb55eeb72569b2ca1b0a2a6da3))

## 3.21.0 - 2026-11-26

### Features

- Middleware: allow_bots sends only a crawler's User-Agent, at most four an address ([`8dd80aa`](https://github.com/vpndetection-io/sdk-erlang/commit/8dd80aa2b64be5625d899fc558c5d111e986a40e))

## 3.20.1 - 2026-11-25

### Fixes

- README: one paid plan, Data; the entitlement example names it ([`456620b`](https://github.com/vpndetection-io/sdk-erlang/commit/456620b334442ffbbd074d18148b06786f157ce1))
- Spec 2026.11.25: descriptions name a paid plan, the entitlement example the Data plan ([`ae6c91b`](https://github.com/vpndetection-io/sdk-erlang/commit/ae6c91b575bc7e7caa18b740890879be15e3a36d))
- Type docs name a paid plan, now that Data is the only one ([`85e48ef`](https://github.com/vpndetection-io/sdk-erlang/commit/85e48ef22b1b0dd375166124138f92c8ee05e82a))

## 3.20.0 - 2026-11-24

### Fixes

- Middleware: a condition on a list member matches any element ([`1f2f05c`](https://github.com/vpndetection-io/sdk-erlang/commit/1f2f05c56966c4c6749346920efd2a1c04b3b2cb))

## 3.19.1 - 2026-11-24

### Fixes

- Refuse a cache option no lookup could use when the client is built ([`8c2d86c`](https://github.com/vpndetection-io/sdk-erlang/commit/8c2d86c3c8c7c7190f8922a647af72ebaa452915))
- Answer a database_downloads limit that is no count with bad_request ([`efd5c82`](https://github.com/vpndetection-io/sdk-erlang/commit/efd5c82d894a4461f9bc26d7b5f28adee22c5360))
- Middleware: refuse an option no request could use when it is built ([`6cbf9d2`](https://github.com/vpndetection-io/sdk-erlang/commit/6cbf9d21b427e2e120b7aa927eeb17830617d6cc))

## 3.19.0 - 2026-11-24

### Features

- Send the user agent of the request you are deciding on with a lookup ([`d9be7ce`](https://github.com/vpndetection-io/sdk-erlang/commit/d9be7ce4f5ea0c289346ddb791b72e5be6834f59))
- Middleware: allow_bots lets a crawler its operator vouches for through ([`06d316f`](https://github.com/vpndetection-io/sdk-erlang/commit/06d316f3891175930506200d45b913375911c1a4))

### Fixes

- Read the bot, service and BitTorrent details' first and last seen days as dates ([`3412075`](https://github.com/vpndetection-io/sdk-erlang/commit/341207562f557799aaeb53d4f9ffdaeb27104f8b))

## 3.18.0 - 2026-11-22

### Features

- Answer is_bot and the bot detail on every lookup ([`bc88383`](https://github.com/vpndetection-io/sdk-erlang/commit/bc88383af7428a9fb688256aa8295f91e4b16401))

### Fixes

- Require the AS's country and RPKI status, as the API always sends them ([`10a434a`](https://github.com/vpndetection-io/sdk-erlang/commit/10a434a4d6d63844c9205bc5d2231edbb3512a65))

## 3.17.0 - 2026-11-20

### Features

- Read the network, service, company and abuse members of an answer ([`59a453b`](https://github.com/vpndetection-io/sdk-erlang/commit/59a453b2acb7f543845091f09f23a62de262b096))

### Fixes

- Cache a spent trial's or a reached cap's answer for a minute at most ([`588ee96`](https://github.com/vpndetection-io/sdk-erlang/commit/588ee966c7eebbb782c48bce40e63e81848e354f))

## 3.16.1 - 2026-11-19

### Fixes

- Re-pin the spec to 2026.11.18: a key over plain HTTP is refused ([`c68da90`](https://github.com/vpndetection-io/sdk-erlang/commit/c68da90d9b76ce85704c66aec5d3517010c82ffe))

## 3.16.0 - 2026-11-18

### Features

- Read cap_reached past a paid plan's overage cap, and re-pin the spec ([`5b4c16d`](https://github.com/vpndetection-io/sdk-erlang/commit/5b4c16dcc1a8ec171a0057508365f88f77aa8214))

## 3.15.0 - 2026-11-16

### Features

- Read the plan's name, required beside its key ([`620ac81`](https://github.com/vpndetection-io/sdk-erlang/commit/620ac8195b15d10200d2f0c10c2789c924265180))

## 3.14.0 - 2026-11-15

### Features

- Re-pin the spec to 2026.11.14: is_bogon on every answer, and provider_name beside each provider ([`4647df3`](https://github.com/vpndetection-io/sdk-erlang/commit/4647df363ff9cc628bdffcebdbbd82759cb0b070))

### Fixes

- README: a bogon answers is_bogon true and every other flag false ([`333a655`](https://github.com/vpndetection-io/sdk-erlang/commit/333a655210cf77d4552e79933701217f969d1a88))
- Release: fail when hex.pm only stages the publish for approval ([`6f432d3`](https://github.com/vpndetection-io/sdk-erlang/commit/6f432d37c5f8b56e57203a0d8a1f234bb803e471))
- Say that a batch request of one address is answered as its lookup ([`85151b5`](https://github.com/vpndetection-io/sdk-erlang/commit/85151b510bb904b978599607f60370767a53508e))
- Re-pin the spec to 2026.11.12: plainer words on the 401 and the batch rate limit ([`e58a38e`](https://github.com/vpndetection-io/sdk-erlang/commit/e58a38e6cb0790c6629be570bde3f498ae646209))

## 3.13.1 - 2026-11-11

### Fixes

- Say the free plan's daily trial and Unlimited, the free plan, and re-pin the spec ([`325c79c`](https://github.com/vpndetection-io/sdk-erlang/commit/325c79ca413e4caf6a5a2d3ea014129e7a2c135a))

## 3.13.0 - 2026-11-11

### Features

- Add trial_expired for a trial key's answers, and re-pin the spec ([`06a2009`](https://github.com/vpndetection-io/sdk-erlang/commit/06a20095175b3e432a8e0a191dc86527dc67f5c6))

## 3.12.2 - 2026-11-11

### Fixes

- Name the Unlimited tier and its terms, and re-pin the spec ([`114859e`](https://github.com/vpndetection-io/sdk-erlang/commit/114859eabc9182fcb04d40d3d715c4f8a8c64469))

## 3.12.1 - 2026-11-11

### Fixes

- Re-pin the spec's 2026.11.11 rebuild: plainer words on lookups without a key ([`5da03ed`](https://github.com/vpndetection-io/sdk-erlang/commit/5da03ed82a3121691c0d4707bf73fba023a3dc48))

## 3.12.0 - 2026-11-11

### Features

- Re-pin the spec to 2026.11.11: a lookup without a key answers more ([`cb81020`](https://github.com/vpndetection-io/sdk-erlang/commit/cb8102004a66e74304ea9c54971ef8ea5e9c51b9))

## 3.11.1 - 2026-11-08

### Fixes

- Refuse a client concurrency that is not an integer of 1 or more in new/1 ([`8dc0567`](https://github.com/vpndetection-io/sdk-erlang/commit/8dc0567a1a099c08528c4227116017c71a695a3e))

## 3.11.0 - 2026-11-07

### Features

- Download the build a database.updated webhook names ([`5884696`](https://github.com/vpndetection-io/sdk-erlang/commit/5884696147666ff5e3d151137eafdcd4f24ea8d1))

### Fixes

- Re-pin the spec to 2026.11.05: the download's build parameter ([`f086519`](https://github.com/vpndetection-io/sdk-erlang/commit/f086519d9f32564e8568d45fcc47ff4c0bfccb79))
- Re-pin the spec to 2026.11.03: a proxy flag keeps its last values ([`731b88f`](https://github.com/vpndetection-io/sdk-erlang/commit/731b88f64ad8acfa82fb5cb29dbc81ce1b126b31))
- Re-pin the spec to 2026.11.02: ID and IDs in its descriptions ([`1bf0553`](https://github.com/vpndetection-io/sdk-erlang/commit/1bf0553332b573c09ce6171992be3a4031277568))
- Re-pin the spec to 2026.11.02: two spent-allowance messages ([`183c943`](https://github.com/vpndetection-io/sdk-erlang/commit/183c943bd6220017baca8e7132efdee36d5958d0))

## 3.10.2 - 2026-10-27

### Fixes

- Read a date-time in lowercase, as RFC 3339 allows ([`51adea1`](https://github.com/vpndetection-io/sdk-erlang/commit/51adea1f670553be6738a22b9722a0008fd11fea))

## 3.10.1 - 2026-10-26

### Fixes

- Re-pin the spec to 2026.10.25: Retry-After on myip's 429 ([`e850504`](https://github.com/vpndetection-io/sdk-erlang/commit/e850504db8271827a5c76ae6d2ff528817ffa782))

## 3.10.0 - 2026-10-24

### Features

- Add oauth_register, for RFC 7591 dynamic client registration ([`3de0e99`](https://github.com/vpndetection-io/sdk-erlang/commit/3de0e9925f3698e38fe476432f484a6a4d17dc4c))

## 3.9.1 - 2026-10-24

### Fixes

- Refuse an answer whose member has the wrong type, at any depth ([`c1d4354`](https://github.com/vpndetection-io/sdk-erlang/commit/c1d4354f21992699089ced4f732b5b6de3cf5670))

## 3.9.0 - 2026-10-20

### Features

- Add location and asn to lookup results, a bogon's included ([`0c57538`](https://github.com/vpndetection-io/sdk-erlang/commit/0c57538bc69ee02904e6b3e445b6dbd0b502740e))

## 3.8.1 - 2026-10-19

### Fixes

- Warn once when a core's result cache has stopped ([`a3ff6cd`](https://github.com/vpndetection-io/sdk-erlang/commit/a3ff6cda5c45f72d9a6913361f2d97c48ccf3534))

## 3.8.0 - 2026-10-19

### Features

- Re-pin the spec to 2026.10.19: num_ports and num_proxies in the pubproxy detail ([`6595868`](https://github.com/vpndetection-io/sdk-erlang/commit/6595868b1417e97afd3c363d7ea800b237155638))

## 3.7.0 - 2026-10-18

### Features

- Re-pin the spec to 2026.10.18: is_pubproxy and the pubproxy detail ([`43c4c0a`](https://github.com/vpndetection-io/sdk-erlang/commit/43c4c0a7cec9ac5bf2bfa7559f5bdf38a82ba313))
- Add a selector for the PROXY protocol's source address ([`d8f2498`](https://github.com/vpndetection-io/sdk-erlang/commit/d8f2498b00398a59f00ebd4d0bb19a7f1a1ec276))

## 3.6.0 - 2026-10-17

### Features

- Re-pin the spec to 2026.10.16: dynamic client registration ([`2669838`](https://github.com/vpndetection-io/sdk-erlang/commit/2669838eb06790b0ad00a1afc7c685e87814869b))

### Fixes

- Take a nil key and an address tuple, and end the cache with its owner ([`8425619`](https://github.com/vpndetection-io/sdk-erlang/commit/84256199ef1810333a19144de8511ee600ec6d98))
- Middleware: warn on a nil key, and name only the ip_selector for a proxy ([`09121a4`](https://github.com/vpndetection-io/sdk-erlang/commit/09121a4ea124f65e3067026efd033a39c791daeb))

## 3.5.3 - 2026-10-16

### Fixes

- Re-pin the spec to 2026.10.15: descriptions in US spelling ([`6d88e6e`](https://github.com/vpndetection-io/sdk-erlang/commit/6d88e6ec3af069038057dd9294d5690ca46d99f6))

## 3.5.2 - 2026-10-14

### Fixes

- Read Retry-After as digits or an RFC 9110 date in GMT, never crashing ([`8087116`](https://github.com/vpndetection-io/sdk-erlang/commit/80871167cbb8584ab5285933b265c8c5dcd7c31b))
- Trim the key and refuse a control character in it; retry an unreadable 2xx ([`183ffdd`](https://github.com/vpndetection-io/sdk-erlang/commit/183ffdd46c7315614675e3d9fb1d4443b2138bd4))

## 3.5.1 - 2026-10-10

### Fixes

- Re-pin the spec to 2026.10.09: rotating a key needs apikeys.reveal ([`fd0af50`](https://github.com/vpndetection-io/sdk-erlang/commit/fd0af502489a402a2ed502a9be4021a8a52b04f6))

## 3.5.0 - 2026-10-05

### Features

- Add the authorization code sign-in, with PKCE ([`23f8da8`](https://github.com/vpndetection-io/sdk-erlang/commit/23f8da89d197f8613b34b12cea9ea7c6332380e1))

### Fixes

- Hand a 503 to the client's retries at once on OTP 28.4 and later ([`e184ac3`](https://github.com/vpndetection-io/sdk-erlang/commit/e184ac393f5fd6d4f91adb02292646bce6d71842))

## 3.4.3 - 2026-10-04

### Fixes

- Re-pin the spec to 2026.10.03: metadata needs no license ([`839d50b`](https://github.com/vpndetection-io/sdk-erlang/commit/839d50bba4ad923b1faca548ae05a40b63caf114))

## 3.4.2 - 2026-10-01

### Fixes

- Share one request per address among concurrent lookups and batches ([`6356d42`](https://github.com/vpndetection-io/sdk-erlang/commit/6356d42c1fd243cbb33eb1a65bab4986601d8fca))
- Leave the caller's own monitor messages alone during a batch ([`e27ec3b`](https://github.com/vpndetection-io/sdk-erlang/commit/e27ec3b6a99618bf02902d706aeaea13c1f8cdea))

## 3.4.1 - 2026-09-29

### Fixes

- Judge an IPv4-mapped address as the IPv4 address it carries ([`0c429dd`](https://github.com/vpndetection-io/sdk-erlang/commit/0c429dd2b0927b07ec3f5da1d8c1714d98717fb3))
- Recognize 26 more reserved ranges as bogons, as the API does ([`4c20b69`](https://github.com/vpndetection-io/sdk-erlang/commit/4c20b694950c669dab89797d1cd7b3c8857b1cda))

## 3.4.0 - 2026-09-27

### Features

- Re-pin the spec to 2026.09.26, adding client_id_metadata_document_supported ([`0027759`](https://github.com/vpndetection-io/sdk-erlang/commit/002775908d8c932863142e1c60dc923d5d737a24))

## 3.3.2 - 2026-09-23

### Fixes

- Drop every trailing slash, refuse impossible timeouts, bound waits ([`0e19828`](https://github.com/vpndetection-io/sdk-erlang/commit/0e1982886398205c8b527c8a97bbb2d73a80514c))
