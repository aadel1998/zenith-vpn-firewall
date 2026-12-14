cmake_minimum_required(VERSION 3.24)
project(ZenithVpnFirewall LANGUAGES CXX RC)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    add_compile_options(/W4 /utf-8 /EHsc /permissive-)
    add_compile_definitions(_WIN32_WINNT=0x0A00 WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS UNICODE _UNICODE)
endif()

set(THIRD_PARTY_DIR "${CMAKE_SOURCE_DIR}/third_party")
set(WINDIVERT_INC "${THIRD_PARTY_DIR}/windivert/include")
set(WINDIVERT_LIB "${THIRD_PARTY_DIR}/windivert/x64/WinDivert.lib")
set(WINDIVERT_DLL "${THIRD_PARTY_DIR}/windivert/x64/WinDivert.dll")
set(WINDIVERT_SYS "${THIRD_PARTY_DIR}/windivert/x64/WinDivert64.sys")

set(WEBVIEW2_INC "${THIRD_PARTY_DIR}/webview2/build/native/include")
set(WEBVIEW2_LIB_STATIC "${THIRD_PARTY_DIR}/webview2/build/native/x64/WebView2LoaderStatic.lib")

# Core library shared by ZenithEngine and tests
add_library(zenith_core STATIC
    engine/adapter_inventory.cpp
    engine/config_store.cpp
    engine/divert_engine.cpp
    engine/dns_sni_inspector.cpp
    engine/iocp_proxy.cpp
    engine/leak_diagnostics.cpp
    engine/process_resolver.cpp
    engine/route_manager.cpp
    engine/rule_engine.cpp
    engine/service_installer.cpp
    engine/wfp_firewall.cpp
)

target_include_directories(zenith_core PUBLIC
    "${CMAKE_SOURCE_DIR}/shared"
    "${CMAKE_SOURCE_DIR}/engine"
    "${THIRD_PARTY_DIR}"
    "${WINDIVERT_INC}"
)

target_link_libraries(zenith_core PUBLIC
    "${WINDIVERT_LIB}"
    ws2_32
    iphlpapi
    fwpuclnt
    rasapi32
    advapi32
    ole32
    shell32
    version
    bcrypt
)

# Privileged Engine / Windows Service
add_executable(ZenithEngine
    engine/main.cpp
)
target_link_libraries(ZenithEngine PRIVATE zenith_core)
add_custom_command(TARGET ZenithEngine POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WINDIVERT_DLL}" "$<TARGET_FILE_DIR:ZenithEngine>"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WINDIVERT_SYS}" "$<TARGET_FILE_DIR:ZenithEngine>"
)

# Un-elevated Desktop Shell (Win32 + Edge WebView2)
add_executable(ZenithStudio WIN32
    ui_host/main.cpp
    ui_host/icon_extractor.cpp
    ui_host/pipe_client.cpp
    ui_host/webview_bridge.cpp
    ui_host/resources/zenith.rc
)
target_include_directories(ZenithStudio PRIVATE
    "${CMAKE_SOURCE_DIR}/shared"
    "${CMAKE_SOURCE_DIR}/ui_host"
    "${THIRD_PARTY_DIR}"
    "${WEBVIEW2_INC}"
)
target_link_libraries(ZenithStudio PRIVATE
    "${WEBVIEW2_LIB_STATIC}"
    dwmapi
    comdlg32
    shell32
    ole32
    windowscodecs
    crypt32
    bcrypt
    version
    advapi32
    shlwapi
)
if(MSVC)
    target_link_options(ZenithStudio PRIVATE /MANIFEST:NO)
endif()

# Unit & Integration Tests
enable_testing()

add_executable(zenith_unit_tests
    tests/test_main.cpp
    tests/test_rule_engine.cpp
    tests/test_dns_sni_parser.cpp
    tests/test_adapter_inventory.cpp
)
target_link_libraries(zenith_unit_tests PRIVATE zenith_core)
add_custom_command(TARGET zenith_unit_tests POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WINDIVERT_DLL}" "$<TARGET_FILE_DIR:zenith_unit_tests>"
)
add_test(NAME ZenithUnitTests COMMAND zenith_unit_tests)

add_executable(zenith_live_tests
    tests/test_wfp_divert_live.cpp
)
target_link_libraries(zenith_live_tests PRIVATE zenith_core)
add_custom_command(TARGET zenith_live_tests POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WINDIVERT_DLL}" "$<TARGET_FILE_DIR:zenith_live_tests>"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WINDIVERT_SYS}" "$<TARGET_FILE_DIR:zenith_live_tests>"
)
