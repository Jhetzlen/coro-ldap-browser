cmake_minimum_required(VERSION 3.25)
project(coro_ldap_browser VERSION 0.3.4 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if("${CMAKE_EXPORT_COMPILE_COMMANDS}" STREQUAL "")
    set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
endif()

option(BROWSER_BUILD_TESTS "Build the model/backend tests" ON)
option(BROWSER_BUILD_GUI "Build the Slint GUI" ON)
include(FetchContent)

# coro-ldap 0.5, an external library: an installed copy (find_package), else the
# v0.5.0 release fetched from GitHub. To build against a local checkout instead,
# set FetchContent's own override: -DFETCHCONTENT_SOURCE_DIR_CORO_LDAP=<path>.
if(NOT FETCHCONTENT_SOURCE_DIR_CORO_LDAP)
    find_package(jhetz_ldap 0.5 CONFIG QUIET COMPONENTS net ad OPTIONAL_COMPONENTS gssapi)
endif()
if(jhetz_ldap_FOUND)
    set(JHETZ_LDAP_WITH_GSSAPI ${jhetz_ldap_gssapi_FOUND})
    message(STATUS "coro-ldap ${jhetz_ldap_VERSION}: installed (${jhetz_ldap_DIR})")
else()
    set(JHETZ_LDAP_BUILD_TESTS OFF)
    set(JHETZ_LDAP_BUILD_EXAMPLES OFF)
    set(JHETZ_LDAP_INSTALL OFF)
    FetchContent_Declare(coro_ldap
        GIT_REPOSITORY https://github.com/Jhetzlen/coro-ldap.git
        GIT_TAG v0.5.0
        EXCLUDE_FROM_ALL
        SYSTEM
    )
    FetchContent_MakeAvailable(coro_ldap)
endif()

# The LDAP and model layer: no UI, unit-testable without a display.
add_library(browser_core STATIC
    src/ad_account.cpp
    src/bulk_edit.cpp
    src/change_log.cpp
    src/compare.cpp
    src/cert_store.cpp
    src/connect_params.cpp
    src/directory_schema.cpp
    src/dump.cpp
    src/edit.cpp
    src/groups.cpp
    src/live.cpp
    src/ldif.cpp
    src/membership.cpp
    src/live_feed.cpp
    src/model.cpp
    src/nav.cpp
    src/photo.cpp
    src/photo_codec.cpp
    src/profiles.cpp
    src/ranged.cpp
    src/recycle_bin.cpp
    src/rights.cpp
    src/reports.cpp
    src/ppolicy.cpp
    src/results_table.cpp
    src/saved_search.cpp
    src/search.cpp
    src/file_dialog.cpp
    src/secret_id.cpp
    src/session.cpp
    src/runtime.cpp
    src/schema_catalog.cpp
    src/server_info.cpp
    src/session_account.cpp
    src/session_bulk.cpp
    src/session_groups.cpp
    src/session_info.cpp
    src/session_ldif.cpp
    src/session_history.cpp
    src/session_membership.cpp
    src/session_recycle.cpp
    src/session_rights.cpp
    src/session_reports.cpp
    src/time_format.cpp
    src/tree_filter.cpp
    src/values.cpp
    src/window_settings.cpp
    src/worker.cpp
)
target_include_directories(browser_core PUBLIC src)
# Active Directory memberships by tokenGroups and the in-chain rule.
target_sources(browser_core PRIVATE src/token_groups.cpp src/session_token_groups.cpp)
find_package(ICU REQUIRED COMPONENTS uc i18n)
find_package(OpenSSL REQUIRED COMPONENTS Crypto)
target_link_libraries(browser_core PUBLIC jhetz::ldap PRIVATE jhetz::ldap_ad ICU::uc ICU::i18n OpenSSL::Crypto)
if(JHETZ_LDAP_WITH_GSSAPI)
    target_sources(browser_core PRIVATE src/gssapi_on.cpp)
else()
    target_sources(browser_core PRIVATE src/gssapi_off.cpp)
endif()
# Saved passwords: Credential Manager on Windows, the Secret Service (libsecret) elsewhere.
if(WIN32)
    target_sources(browser_core PRIVATE src/secret_store_wincred.cpp src/file_dialog_windows.cpp)
    target_link_libraries(browser_core PRIVATE advapi32 crypt32 ncrypt)
    # Photos: JPEG encoding through Windows Imaging Component (photo_codec.cpp).
    target_link_libraries(browser_core PRIVATE windowscodecs ole32 shell32 uuid)
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(LIBSECRET REQUIRED IMPORTED_TARGET libsecret-1>=0.19)
    target_sources(browser_core PRIVATE src/secret_store_libsecret.cpp src/file_dialog_portal.cpp)
    target_link_libraries(browser_core PRIVATE PkgConfig::LIBSECRET)
endif()
target_compile_options(browser_core PRIVATE "$<IF:$<CXX_COMPILER_ID:MSVC>,/W4;/utf-8;/bigobj;/Zc:preprocessor;/D_CRT_SECURE_NO_WARNINGS,-Wall;-Wextra;-Wpedantic>")

if(BROWSER_BUILD_GUI)
    # An installed Slint 1.19+ if found, else built from source with cargo.
    set(SLINT_FEATURE_BACKEND_QT OFF CACHE BOOL "")
    set(SLINT_FEATURE_RENDERER_SOFTWARE ON CACHE BOOL "")
    FetchContent_Declare(Slint
        GIT_REPOSITORY https://github.com/slint-ui/slint.git
        GIT_TAG v1.19.1
        GIT_SHALLOW TRUE
        SOURCE_SUBDIR api/cpp
        SYSTEM
        FIND_PACKAGE_ARGS 1.19
    )
    FetchContent_MakeAvailable(Slint)
    # A static CRT (CMAKE_MSVC_RUNTIME_LIBRARY MultiThreaded, scripts/package-windows.ps1
    # -Flavor static): Slint's Rust code and the C it compiles must link it too.
    if(MSVC AND TARGET slint_cpp AND NOT BUILD_SHARED_LIBS AND CMAKE_MSVC_RUNTIME_LIBRARY MATCHES "^MultiThreaded(Debug)?$")
        corrosion_add_target_rustflags(slint_cpp -Ctarget-feature=+crt-static)
    endif()
    # A static Slint on Windows: winit's IME calls need imm32, which Corrosion does not list.
    if(WIN32 AND TARGET slint_cpp AND NOT BUILD_SHARED_LIBS)
        target_link_libraries(slint_cpp INTERFACE imm32)
    endif()
    # A static Slint on Linux: the same for its use of fontconfig.
    if(UNIX AND NOT APPLE AND TARGET slint_cpp AND NOT BUILD_SHARED_LIBS)
        pkg_check_modules(FONTCONFIG REQUIRED IMPORTED_TARGET fontconfig)
        target_link_libraries(slint_cpp INTERFACE PkgConfig::FONTCONFIG)
    endif()
    # The window: everything but main(), which the window tests link too.
    add_library(browser_gui STATIC src/app.cpp src/app_connect.cpp src/app_reconnect.cpp src/app_edit.cpp src/app_live.cpp src/app_io.cpp src/app_files.cpp src/app_info.cpp src/app_compare.cpp src/app_filter.cpp src/app_membership.cpp src/app_account.cpp src/app_demo.cpp src/app_nav.cpp src/app_rights.cpp src/app_table.cpp src/app_reports.cpp src/app_history.cpp src/app_recycle.cpp src/app_bulk.cpp src/app_photo.cpp src/screenshot.cpp)
    target_link_libraries(browser_gui PUBLIC browser_core Slint::Slint)
    target_compile_options(browser_gui PRIVATE "$<IF:$<CXX_COMPILER_ID:MSVC>,/W4;/utf-8;/bigobj;/Zc:preprocessor;/D_CRT_SECURE_NO_WARNINGS,-Wall;-Wextra>")
    # Icons and fonts inside the executable: Slint's default loads them at run time from
    # their absolute paths in this source tree, which do not exist on another machine.
    set_property(TARGET browser_gui PROPERTY SLINT_EMBED_RESOURCES embed-files)
    # Several C++ files: in one, the generated code takes GCC some 10 minutes and 9 GB.
    slint_target_sources(browser_gui ui/app.slint COMPILATION_UNITS 4)
    add_executable(coro-ldap-browser src/main.cpp src/win_shell.cpp)
    target_link_libraries(coro-ldap-browser PRIVATE browser_gui)
    target_compile_options(coro-ldap-browser PRIVATE "$<IF:$<CXX_COMPILER_ID:MSVC>,/W4;/utf-8;/bigobj;/Zc:preprocessor;/D_CRT_SECURE_NO_WARNINGS,-Wall;-Wextra>")
    if(WIN32)
        # UTF-8 process code page: non-ASCII DNs on the command line, non-ASCII file paths.
        target_sources(coro-ldap-browser PRIVATE src/coro-ldap-browser.manifest)
        # The executable's icon (Explorer, pinned taskbar shortcuts).
        enable_language(RC)
        target_sources(coro-ldap-browser PRIVATE src/coro-ldap-browser.rc)
        # A GUI program: no console window of its own. main() stays the entry
        # point; win_shell writes to the parent console when there is one.
        set_target_properties(coro-ldap-browser PROPERTIES WIN32_EXECUTABLE ON)
        if(MSVC)
            target_link_options(coro-ldap-browser PRIVATE /ENTRY:mainCRTStartup)
        endif()
        # OpenSSL's legacy provider (older .pfx files: RC2, 40-bit), loaded at run
        # time from the executable's directory; vcpkg puts it in bin/ or debug/bin/.
        get_filename_component(openssl_prefix "${OPENSSL_INCLUDE_DIR}" DIRECTORY)
        if(CMAKE_BUILD_TYPE STREQUAL "Debug")
            set(openssl_bins "${openssl_prefix}/debug/bin" "${openssl_prefix}/bin")
        else()
            set(openssl_bins "${openssl_prefix}/bin" "${openssl_prefix}/debug/bin")
        endif()
        find_file(BROWSER_OPENSSL_LEGACY legacy.dll HINTS ${openssl_bins} NO_DEFAULT_PATH NO_CACHE)
        if(BROWSER_OPENSSL_LEGACY)
            add_custom_command(TARGET coro-ldap-browser POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different "${BROWSER_OPENSSL_LEGACY}" $<TARGET_FILE_DIR:coro-ldap-browser>)
        else()
            message(STATUS "OpenSSL legacy.dll not found: old .pfx files (RC2) will not open")
        endif()
        # No rpath on Windows: slint_cpp.dll (and any other imported DLL) next to the executable.
        # None in a fully static build, where copy_if_different would get no source.
        set(browser_dlls "$<TARGET_RUNTIME_DLLS:coro-ldap-browser>")
        add_custom_command(TARGET coro-ldap-browser POST_BUILD
            COMMAND "$<IF:$<BOOL:${browser_dlls}>,${CMAKE_COMMAND};-E;copy_if_different;${browser_dlls};$<TARGET_FILE_DIR:coro-ldap-browser>,${CMAKE_COMMAND};-E;true>"
            COMMAND_EXPAND_LISTS)
    endif()
endif()

if(BROWSER_BUILD_TESTS)
    FetchContent_Declare(Catch2
        GIT_REPOSITORY https://github.com/catchorg/Catch2.git
        GIT_TAG v3.16.1
        GIT_SHALLOW TRUE
        SYSTEM
        FIND_PACKAGE_ARGS 3 CONFIG
    )
    FetchContent_MakeAvailable(Catch2)
    enable_testing()
    add_executable(browser_tests tests/runtime_listener.cpp tests/runtime_tests.cpp tests/model_tests.cpp tests/profile_tests.cpp tests/search_tests.cpp tests/edit_tests.cpp tests/change_log_tests.cpp tests/history_server_tests.cpp tests/session_tests.cpp tests/write_tests.cpp tests/live_tests.cpp tests/live_server_tests.cpp tests/paging_tests.cpp tests/values_tests.cpp tests/ldif_tests.cpp tests/import_tests.cpp tests/groups_tests.cpp tests/schema_tests.cpp tests/compare_tests.cpp tests/cert_tests.cpp tests/membership_tests.cpp tests/dirsync_server_tests.cpp tests/tree_filter_tests.cpp tests/account_tests.cpp tests/nav_tests.cpp tests/rights_tests.cpp tests/ad_schema_tests.cpp tests/reports_tests.cpp tests/ppolicy_tests.cpp tests/results_table_tests.cpp tests/ranged_tests.cpp tests/ranged_server_tests.cpp tests/recycle_bin_tests.cpp tests/bulk_edit_tests.cpp tests/photo_tests.cpp tests/file_dialog_tests.cpp tests/ad_features_server_tests.cpp)
    target_sources(browser_tests PRIVATE tests/token_groups_tests.cpp tests/token_groups_server_tests.cpp)
    target_link_libraries(browser_tests PRIVATE browser_core Catch2::Catch2WithMain OpenSSL::Crypto)
    if(NOT WIN32)
        target_link_libraries(browser_tests PRIVATE PkgConfig::LIBSECRET)# GIO: the portal the tests play
    endif()
    target_compile_options(browser_tests PRIVATE "$<IF:$<CXX_COMPILER_ID:MSVC>,/W4;/utf-8;/bigobj;/Zc:preprocessor;/D_CRT_SECURE_NO_WARNINGS,-Wall;-Wextra>")
    add_test(NAME browser_tests COMMAND browser_tests)
    set(test_programs browser_tests)
    if(BROWSER_BUILD_GUI)
        # The window itself, without a display.
        add_executable(window_tests tests/runtime_listener.cpp tests/window_tests.cpp)
        target_link_libraries(window_tests PRIVATE browser_gui Catch2::Catch2WithMain)
        target_compile_options(window_tests PRIVATE "$<IF:$<CXX_COMPILER_ID:MSVC>,/W4;/utf-8;/bigobj;/Zc:preprocessor;/D_CRT_SECURE_NO_WARNINGS,-Wall;-Wextra>")
        add_test(NAME window_tests COMMAND window_tests)
        set_tests_properties(window_tests PROPERTIES SKIP_RETURN_CODE 4)# all skipped: no server
        list(APPEND test_programs window_tests)
    endif()
    if(WIN32)
        # Slint turns BUILD_SHARED_LIBS on, so Catch2 may be a DLL: next to the test executables.
        # None in a static build, as above.
        foreach(program IN LISTS test_programs)
            set(test_dlls "$<TARGET_RUNTIME_DLLS:${program}>")
            add_custom_command(TARGET ${program} POST_BUILD
                COMMAND "$<IF:$<BOOL:${test_dlls}>,${CMAKE_COMMAND};-E;copy_if_different;${test_dlls};$<TARGET_FILE_DIR:${program}>,${CMAKE_COMMAND};-E;true>"
                COMMAND_EXPAND_LISTS)
        endforeach()
    endif()
endif()
