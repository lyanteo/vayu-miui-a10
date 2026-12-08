#include <stdint.h>
#include <stdio.h>
#include <ctype.h>
#include <locale.h>
#include <string.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>
#include <locale>
#include <sstream>

#if !defined(__ANDROID__) || __ANDROID_API__ != 29
#error Q0 requires Android API 29 declarations
#endif
#ifndef _LIBCPP_SUPPORT_XLOCALE_POSIX_L_FALLBACK_H
#error Q0 requires the established Q POSIX fallback guard
#endif

// Require every skipped fallback function to come from actual sysroot headers.
#define REQUIRE_LOCALE(name) static_assert(sizeof(&::name) > 0, #name " must be declared by bionic")
REQUIRE_LOCALE(isalnum_l); REQUIRE_LOCALE(isalpha_l); REQUIRE_LOCALE(isblank_l);
REQUIRE_LOCALE(iscntrl_l); REQUIRE_LOCALE(isdigit_l); REQUIRE_LOCALE(isgraph_l);
REQUIRE_LOCALE(islower_l); REQUIRE_LOCALE(isprint_l); REQUIRE_LOCALE(ispunct_l);
REQUIRE_LOCALE(isspace_l); REQUIRE_LOCALE(isupper_l); REQUIRE_LOCALE(isxdigit_l);
REQUIRE_LOCALE(iswalnum_l); REQUIRE_LOCALE(iswalpha_l); REQUIRE_LOCALE(iswblank_l);
REQUIRE_LOCALE(iswcntrl_l); REQUIRE_LOCALE(iswdigit_l); REQUIRE_LOCALE(iswgraph_l);
REQUIRE_LOCALE(iswlower_l); REQUIRE_LOCALE(iswprint_l); REQUIRE_LOCALE(iswpunct_l);
REQUIRE_LOCALE(iswspace_l); REQUIRE_LOCALE(iswupper_l); REQUIRE_LOCALE(iswxdigit_l);
REQUIRE_LOCALE(toupper_l); REQUIRE_LOCALE(tolower_l); REQUIRE_LOCALE(towupper_l); REQUIRE_LOCALE(towlower_l);
REQUIRE_LOCALE(strcoll_l); REQUIRE_LOCALE(strxfrm_l); REQUIRE_LOCALE(strftime_l);
REQUIRE_LOCALE(wcscoll_l); REQUIRE_LOCALE(wcsxfrm_l);
#undef REQUIRE_LOCALE

int main() {
    std::__1::istringstream input("17 42");
    const std::__1::locale classic = std::__1::locale::classic();
    input.imbue(classic);
    int first = 0, second = 0;
    if (!(input >> first >> second) || first != 17 || second != 42) return 10;
    if (!std::__1::use_facet<std::__1::ctype<char>>(classic).is(std::__1::ctype_base::alpha, 'A')) return 11;
    locale_t locale = newlocale(LC_ALL_MASK, "C", nullptr);
    if (!locale) return 12;
    const bool classified = isalpha_l('A', locale) && isdigit_l('9', locale) && !isdigit_l('A', locale)
        && iswalpha_l(L'A', locale) && !iswalpha_l(L'9', locale)
        && tolower_l('A', locale) == 'a' && toupper_l('a', locale) == 'A'
        && towlower_l(L'A', locale) == L'a' && towupper_l(L'a', locale) == L'A';
    char narrow[16] = {};
    wchar_t wide[16] = {};
    const bool collated = strcoll_l("a", "b", locale) < 0 && wcscoll_l(L"a", L"b", locale) < 0
        && strxfrm_l(narrow, "abc", sizeof(narrow), locale) == 3 && strcmp(narrow, "abc") == 0
        && wcsxfrm_l(wide, L"abc", sizeof(wide) / sizeof(wide[0]), locale) == 3 && wcscmp(wide, L"abc") == 0;
    struct tm date = {};
    date.tm_year = 70; date.tm_mon = 0; date.tm_mday = 1;
    char year[16] = {};
    const bool formatted = strftime_l(year, sizeof(year), "%Y", &date, locale) == 4 && strcmp(year, "1970") == 0;
    freelocale(locale);
    if (!classified || !collated || !formatted) return 13;
    puts("VINTF_Q_PLATFORM_LOCALE=ok");
    return 0;
}
