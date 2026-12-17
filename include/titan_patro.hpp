#pragma once
/**
 * titan_patro.hpp — Bikram Sambat (BS) Calendar Engine (Fixed Register TIME_PATRO_BS = 0x0510)
 *
 * Parity with v1 D:\dolphin-server\include\titan_patro.hpp & danphe-web TitanPatro.
 */

#include "server_reg_symbols.hpp"

#include <array>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <string>

namespace dolphin::patro {

inline constexpr uint16_t PATRO_REGISTER = reg::TIME_PATRO_BS;

struct BsDate {
    int year  = 2080;
    int month = 1;
    int day   = 1;
};

inline double toJulianDay(int year, int month, int day) {
    int y = year;
    int m = month;
    if (m <= 2) { --y; m += 12; }
    const int a = y / 100;
    const int b = 2 - a + a / 4;
    return std::floor(365.25 * (y + 4716)) + std::floor(30.6001 * (m + 1)) + day + b - 1524.5;
}

inline std::array<int, 12> bsMonthDays(int bsYear) {
    static const std::array<std::array<int, 12>, 7> kTable = {{
        {{31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30}},
        {{31, 31, 32, 32, 31, 30, 30, 29, 30, 29, 30, 30}},
        {{31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 31}},
        {{30, 32, 31, 32, 31, 30, 30, 30, 29, 30, 29, 31}},
        {{31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30}},
        {{31, 31, 32, 31, 32, 30, 30, 29, 30, 29, 30, 30}},
        {{31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 31}}
    }};
    if (bsYear >= 2080 && bsYear <= 2086) return kTable[static_cast<size_t>(bsYear - 2080)];
    return {{31, 31, 32, 31, 31, 30, 30, 30, 29, 30, 29, 30}};
}

inline BsDate fromAD(int year, int month, int day) {
    const double targetJdn = toJulianDay(year, month, day);
    double currentJdn = toJulianDay(2023, 4, 15);
    int bsYear = 2080;
    int bsMonth = 1;
    while (bsYear <= 2086) {
        int daysInYear = 0;
        for (const int d : bsMonthDays(bsYear)) daysInYear += d;
        if (currentJdn + daysInYear > targetJdn) break;
        currentJdn += daysInYear;
        ++bsYear;
    }
    const auto mDays = bsMonthDays(bsYear);
    while (bsMonth <= 12) {
        const int daysInMonth = mDays[static_cast<size_t>(bsMonth - 1)];
        if (currentJdn + daysInMonth > targetJdn) break;
        currentJdn += daysInMonth;
        ++bsMonth;
    }
    BsDate out;
    out.year  = bsYear;
    out.month = bsMonth;
    out.day   = 1 + static_cast<int>(std::llround(targetJdn - currentJdn));
    return out;
}

inline std::string formatBs(const BsDate& bs) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d", bs.year, bs.month, bs.day);
    return buf;
}

} // namespace dolphin::patro
