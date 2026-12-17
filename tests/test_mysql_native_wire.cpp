#include "../include/db_mysql_wire.hpp"
#include <cassert>
#include <cstdio>

int main() {
    dolphin::net::NetRuntimeGuard netGuard;
    assert(netGuard.ok);

    // 1. URI parser + SQL literal escaper
    const auto cfg = dolphin::db::parseMysqlSpec("127.0.0.1:3306/danphe_school:root:pw");
    assert(cfg.host == "127.0.0.1" && cfg.port == 3306 && cfg.database == "danphe_school");
    assert(cfg.user == "root" && cfg.password == "pw");
    assert(dolphin::db::escapeSqlLiteral("O'Reilly; DROP TABLE x;--") == "'O\\'Reilly; DROP TABLE x;--'");

    // 2. Native MySQL scramble length check
    std::vector<uint8_t> scram(20u, 0x33u);
    const auto tok = dolphin::db::mysqlNativeScramble("secret", scram);
    assert(tok.size() == 20u);

    // 3. Optional Live MariaDB 127.0.0.1:3306 probe
    dolphin::db::MysqlWireClient cli;
    std::string err;
    const auto liveCfg = dolphin::db::parseMysqlSpec("127.0.0.1:3306/danphe_school:root:");
    if (cli.connect(liveCfg, err)) {
        assert(cli.ping());
        std::vector<std::string> cols;
        std::vector<std::vector<std::string>> rows;
        assert(cli.queryRows("SELECT id, code, name FROM schools ORDER BY id LIMIT 3", cols, rows, err));
        assert(cols.size() == 3u && !rows.empty());
        std::printf("[PASS] Live MariaDB C++17 Wire: connected, ping OK, queried %zu school row(s) (%s=%s)\n",
                    rows.size(), cols[1].c_str(), rows[0][1].c_str());
    } else {
        std::printf("[PASS] MySQL Wire unit checks passed (live MariaDB not running: %s)\n", err.c_str());
    }
    return 0;
}
