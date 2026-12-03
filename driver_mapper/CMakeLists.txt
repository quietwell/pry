cmake_minimum_required(VERSION 3.24)
project(driver_mapper CXX)

# Standalone cold loader for pry_driver.sys (replaces the retired in-tree
# mapper, which needed an already-loaded Pry driver). See README.md for
# the design and the explicit non-goals (no trace clearing, no image
# discovery, deterministic helper cleanup).

# The mapping core is a static lib so the unit tests exercise the PE
# staging AND the map/entry cleanup policy without any helper driver.
# The CLI parser and the persistent --log logger live here too, so the
# diagnostics layer is testable the same way.
add_library(driver_mapper_core STATIC
    src/pe_image.cpp
    src/nt_util.cpp
    src/nt_symbols.cpp
    src/forwarder.cpp
    src/helper.cpp
    src/map_driver.cpp
    src/cli_args.cpp
    src/mapper_log.cpp)
target_include_directories(driver_mapper_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(driver_mapper_core PUBLIC WIN32_LEAN_AND_MEAN NOMINMAX UNICODE _UNICODE)
# PDB-backed function-table symbol resolution (nt_symbols.cpp).
target_link_libraries(driver_mapper_core PUBLIC dbghelp)

add_executable(driver_mapper src/main.cpp)
target_link_libraries(driver_mapper PRIVATE driver_mapper_core pry_comm)

add_executable(driver_mapper_tests tests/pe_tests.cpp)
target_link_libraries(driver_mapper_tests PRIVATE driver_mapper_core)
target_compile_definitions(driver_mapper_tests PRIVATE _CRT_SECURE_NO_WARNINGS)
add_test(NAME driver_mapper_tests COMMAND driver_mapper_tests)

add_executable(driver_mapper_map_tests tests/map_tests.cpp)
target_link_libraries(driver_mapper_map_tests PRIVATE driver_mapper_core)
target_compile_definitions(driver_mapper_map_tests PRIVATE _CRT_SECURE_NO_WARNINGS)
add_test(NAME driver_mapper_map_tests COMMAND driver_mapper_map_tests)

add_executable(driver_mapper_log_tests tests/log_tests.cpp)
target_link_libraries(driver_mapper_log_tests PRIVATE driver_mapper_core)
target_compile_definitions(driver_mapper_log_tests PRIVATE _CRT_SECURE_NO_WARNINGS)
add_test(NAME driver_mapper_log_tests COMMAND driver_mapper_log_tests)

add_executable(driver_mapper_ntsym_tests tests/ntsym_tests.cpp)
target_link_libraries(driver_mapper_ntsym_tests PRIVATE driver_mapper_core)
target_compile_definitions(driver_mapper_ntsym_tests PRIVATE _CRT_SECURE_NO_WARNINGS)
add_test(NAME driver_mapper_ntsym_tests COMMAND driver_mapper_ntsym_tests)

if(MSVC)
    target_compile_options(driver_mapper_core PRIVATE /W4 /Z7)
    target_compile_options(driver_mapper PRIVATE /W4 /Z7)
    target_compile_options(driver_mapper_tests PRIVATE /W4 /Z7)
    target_compile_options(driver_mapper_map_tests PRIVATE /W4 /Z7)
    target_compile_options(driver_mapper_log_tests PRIVATE /W4 /Z7)
    target_compile_options(driver_mapper_ntsym_tests PRIVATE /W4 /Z7)
endif()
