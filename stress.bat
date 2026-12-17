@echo off
setlocal
call build.bat
if errorlevel 1 exit /b 1

echo [STRESS 1/2] Compiling and Running Raw C++17 Multi-Threaded Power Benchmark...
g++ -std=c++17 -O2 -s -Wall -Wextra -Werror -static -Iinclude tests\stress_cpp_power.cpp -o build\stress_cpp_power.exe
if errorlevel 1 exit /b 1
build\stress_cpp_power.exe
if errorlevel 1 exit /b 1

echo [STRESS 2/2] Running 32-Client 20,000-Op Live TCP + Dual-Bus Failover Stress...
node tests\stress_dual_bus_v2.js
if errorlevel 1 exit /b 1
