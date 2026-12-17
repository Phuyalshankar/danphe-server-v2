@echo off
setlocal
if not exist build mkdir build

echo [1/4] Compiling TypeScript Named-Symbol SDK...
call tsc -p tsconfig.json
if errorlevel 1 exit /b 1

echo [2/4] Running Normative Wire and Parity Contract Audit...
call node tests\audit_server_contract.js
if errorlevel 1 exit /b 1

echo [3/4] Compiling and Running C++17 Dual-Bus Core Tests and Production Daemon...
g++ -std=c++17 -O2 -s -Wall -Wextra -Werror -static -Iinclude tests\test_dual_bus_core.cpp -o build\test_dual_bus_core.exe
if errorlevel 1 exit /b 1
build\test_dual_bus_core.exe
if errorlevel 1 exit /b 1

g++ -std=c++17 -Os -s -ffunction-sections -fdata-sections -Wl,--gc-sections -Wall -Wextra -Werror -static -Iinclude src\main.cpp -lws2_32 -o build\dolphin_server_v2.exe
if errorlevel 1 exit /b 1

echo [4/4] Running Live TCP/HTTP Edge and Real DB Pool/Transaction Suites...
call node tests\test_db_pool_transactions.js
if errorlevel 1 exit /b 1
call node tests\test_live_dual_bus_daemon.js
if errorlevel 1 exit /b 1
call node tests\test_realtime_tx_rx.js
if errorlevel 1 exit /b 1
call node tests\test_step4_auth_media_cron.js
if errorlevel 1 exit /b 1
call node tests\test_dls1_mount.js
if errorlevel 1 exit /b 1
call node tests\test_school_blueprint_e2e.js
if errorlevel 1 exit /b 1
call node tests\test_siso_finance_ui_proof.js
if errorlevel 1 exit /b 1
call node tests\test_backup_and_edge_gateways.js
if errorlevel 1 exit /b 1
call node tests\test_slot_registry_fortress.js
if errorlevel 1 exit /b 1
call node tests\test_snapshot_backup_restore.js
if errorlevel 1 exit /b 1
g++ -std=c++17 -O2 -s -Wall -Wextra -Werror -static -Iinclude tests\test_mysql_native_wire.cpp -lws2_32 -o build\test_mysql_native_wire.exe
if errorlevel 1 exit /b 1
build\test_mysql_native_wire.exe
if errorlevel 1 exit /b 1

echo [ALL PASS] Dolphin-Server v2 Build, Audit, Core, and Live E2E Passed!
