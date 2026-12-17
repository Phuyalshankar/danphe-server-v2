# AI & Agent Directives: Dolphin-Server v2
> **Mandatory Guidelines for all AI Coding Assistants, LLMs, and Human Contributors**
> Any agent or developer operating inside `D:\dolphin-server-v2` MUST read and obey these rules without exception.
> Legacy v1 reference lives untouched in `D:\dolphin-server` (read-only reference for 100% feature parity).

---

## RULE #1: `register-plan/` नै सर्वोच्च सत्य (STRICT SINGLE SOURCE OF TRUTH)

1. **योजना (Blueprint) बिना कोड वर्जित**:
   - कुनै पनि AI ले मनपरी रेजिस्टर ठेगाना (Magic Numbers), स्लट इन्डेक्स, ओपकोड, वा बाइनरी बाइट-अर्डर सिर्जना गर्न पाउने छैन।
   - कोड लेख्नु, सम्पादन गर्नु, वा रिफ्याक्टर गर्नुअघि AI ले अनिवार्य रूपमा [register-plan/](file:///D:/dolphin-server-v2/register-plan) हेर्नै पर्छ:
     - [00_MASTER_SERVER_REGISTER_MAP.md](file:///D:/dolphin-server-v2/register-plan/00_MASTER_SERVER_REGISTER_MAP.md) — `0x0000 - 0x7FFF` सम्पूर्ण सर्भर रेजिस्टर बैंक विभाजन र ६४-बिट बस ठेगाना
     - [01_AUTH_RBAC_TENANT_REGISTERS.md](file:///D:/dolphin-server-v2/register-plan/01_AUTH_RBAC_TENANT_REGISTERS.md) — Auth, Claims, RateLimit, CORS/CSRF, RBAC र Tenant Fence (`0x0200 - 0x02FF`)
     - [02_DB_UNIVERSAL_OPCODES.md](file:///D:/dolphin-server-v2/register-plan/02_DB_UNIVERSAL_OPCODES.md) — Universal Multi-DB Binary Bus (`0x0800 - 0x08FF`: MySQL, Postgres, TimescaleDB, SQLite, MongoDB, Redis, TitanKV) + Plans (`0x7000 - 0x7FFF`)
     - [03_SISO_RX_TX_ACTION_CONTRACT.md](file:///D:/dolphin-server-v2/register-plan/03_SISO_RX_TX_ACTION_CONTRACT.md) — `tx` (`TX_STREAM` vs `TX_CMD`), `rx` Replay/Fence, र Binary `action` (`0x0700 - 0x07FF`)
     - [04_NOTIF_WAKE_FCM_REGISTERS.md](file:///D:/dolphin-server-v2/register-plan/04_NOTIF_WAKE_FCM_REGISTERS.md) — Notifications / FCM Doorbell (`0x0600 - 0x06FF`) र External Edge (`0x0400 - 0x04FF`)
     - [05_DOLP_SERVER_WIRE_CONTRACT.md](file:///D:/dolphin-server-v2/register-plan/05_DOLP_SERVER_WIRE_CONTRACT.md) — बाइट-तहको Normative Wire Contract (`.dpk2`, 64-bit `TitanOpcode64`, `'S','I'`, `'S','X'`, `'D','B'`/`'D','R'`, `'A','C'`, Error Codes)
     - [06_V1_FEATURE_PARITY_AND_HARDENING.md](file:///D:/dolphin-server-v2/register-plan/06_V1_FEATURE_PARITY_AND_HARDENING.md) — `D:\dolphin-server` (v1) को १००% फिचर संरक्षण र मजबुती अपग्रेड सूची
2. **परिवर्तन प्रक्रिया (Change Protocol)**:
   - नयाँ रेजिस्टर वा ओपकोड थप्दा पहिले `register-plan/*.md` अपडेट गर्नुपर्छ, अनि `include/server_reg_symbols.hpp` + `src/ts/reg_symbols.ts` सिङ्क गरी `node tests/audit_server_contract.js` पास गर्नुपर्छ।

---

## RULE #1.5: SISO `rx`, `tx`, र `action` मात्र — नो REST स्ट्रिङ / नो RAW SQL WIRE

1. **Named Symbols + Binary Wire**:
   - एप कोडमा सधैँ TypeScript/JS **Named Symbols** (`db.students.find(...)`, `action.emit(...)`, `tx.cmd(...)`, `rx.subscribe(...)`) मात्र प्रयोग गर्नुपर्छ।
   - वायरमा कच्चा SQL स्ट्रिङ (`SELECT ...`), Mongoose query JSON, वा REST `/api/...` स्ट्रिङ रूटिङ पठाउन सख्त निषेध छ।
   - जटिल १५% क्वेरी वा ACID लेनदेन `planId` (`0x7000 - 0x7FFF`) बाइनरी ओपकोडबाट मात्र चल्नेछ।
2. **मजबुत `tx`, `rx`, र `action` नियम**:
   - `tx` मा `TX_STREAM` (coalesced live feed) र `TX_CMD` (idempotency key + ACK required) स्पष्ट छुट्याउनुपर्छ।
   - `rx` सधैँ `(tenantHash, entityReg, seq)` फेन्सभित्र चल्नुपर्छ; टुटेको जडानमा `seq` बाट delta replay हुनुपर्छ।
   - हरेक `action` (`0x0700 - 0x07FF`) ले वायर तहमा `AUTH_RBAC` र tenant boundary पास नगरी DB वा disk छुन पाउँदैन।

---

## RULE #2: शून्य REGEX र शून्य JSON भित्री कोर (STRICT ZERO REGEX & ZERO JSON CORE)

1. **भित्री कोरमा शून्य JSON**:
   - Kernel (`0x0000`), Bus (`0x0100`), Auth (`0x0200`), Disk (`0x0300`), Action (`0x0700`), DB Bus (`0x0800`), र TS Wire Codec भित्र `JSON.stringify`, `JSON.parse`, वा C++ JSON parser प्रयोग गर्न **पूर्ण प्रतिबन्ध** छ।
2. **External Boundary Edge Isolation (`0x0400 - 0x04FF`)**:
   - बाहिरी संसार (Payment gateways, SMS/SMTP, FCM REST, तेस्रो-पक्ष HTTP webhooks) का JSON/REST सन्देशहरू केवल `0x0400 - 0x04FF` Edge Gateway भित्र मात्र सीमित रहन्छन्। Edge ले boundary मा तुरुन्त JSON <-> SISO1 बाइनरी रूपान्तरण गरी कोरमा शुद्ध बाइनरी मात्र पठाउँछ।
3. **शून्य RegExp**:
   - पार्सर र प्रोटोकल डिकोडरमा `RegExp` / `<regex>` प्रयोग गर्न निषेध छ; १००% deterministic character/byte scanner (`charCodeAt` / `uint8_t*`) प्रयोग गर्नुपर्छ।

---

## RULE #3: मोड्युलर कोड र १००० लाइनको कडा सीमा (STRICT <= 1000 LINES PER FILE)

1. `D:\dolphin-server-v2` भित्रको कुनै पनि कोड फाइल (`.hpp`, `.cpp`, `.ts`, `.js`) **१००० लाइनभन्दा बढी हुन पाउने छैन** (आदर्श सीमा: ८० - ३५० लाइन)।
2. मोनोलिथिक प्लान एक्जिक्युटर निषेध छ; प्रत्येक DB एड्याप्टर (`mysql`, `postgres`, `timescale`, `sqlite`, `mongo`, `redis`, `titan_kv`) छुट्टाछुट्टै फाइलमा रहनुपर्छ।

---

## RULE #4: नो सिङ्गल-सकेट बटलनेक र अनिवार्य पुल्ड बाइनरी DB (POOLED & PARAMETERIZED ONLY)

1. प्रोडक्सन DB एड्याप्टरमा एउटै ग्लोबल म्युटेक्स भएको सिङ्गल-सकेट क्लाइन्ट राख्न निषेध छ। हरेक एड्याप्टरले कनेक्सन पुल (`poolMin >= 2`, `poolMax <= 32`) र नन-ब्लकिङ वर्कर क्यु प्रयोग गर्नुपर्छ।
2. SQL वा Mongo क्वेरी कहिल्यै भ्यालु स्ट्रिङ जोडेर (string concatenation) बनाउनु हुँदैन; बाइनरी प्रेडिकेट/म्युटेसन फ्रेमबाट सिधै parameterized prepared binding / BSON AST बन्नुपर्छ।

---

## RULE #5: कार्यक्षेत्र र शून्य फिचर ह्रास (CONFINEMENT & ZERO FEATURE REGRESSION)

1. **पृथक कार्यक्षेत्र**: सम्पूर्ण नयाँ काम `D:\dolphin-server-v2` भित्र मात्र गर्ने; पुरानो `D:\dolphin-server` को कोड नबिगार्ने (केवल फिचर तुलना सन्दर्भका लागि हेर्ने)।
2. **No Feature Loss**: `06_V1_FEATURE_PARITY_AND_HARDENING.md` मा सूचीबद्ध हरेक पुरानो फिचर (64-bit address bus, 6B ESP8266 `'S','I'`, WAL shards, DLS1, `scrypt`/HMAC crypto, Bikram Sambat Patro, TimescaleDB time-series, RateLimiter, RBAC hierarchy) v2 मा अझ मजबुत रूपमा कायम हुनै पर्छ।
3. **Zero Guessing & शुद्ध नेपाली**: प्रमाणित नभएको कुरा "पास भयो" नभन्ने; सधैँ `tsc` र `node tests/audit_server_contract.js` चलाएर नतिजा देखाउने; प्रयोगकर्तासँग शुद्ध नेपाली भाषामा संवाद गर्ने।
