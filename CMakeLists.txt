cmake_minimum_required(VERSION 3.20)
project(sinha VERSION 1.2.0 LANGUAGES C CXX)

include(GNUInstallDirs)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(SINHA_BUILD_SHARED "Build sinha as a shared library (DLL on Windows)" ON)
option(SINHA_BUILD_STATIC "Also build a static library" OFF)
option(SINHA_BUILD_TESTS "Build unit tests" ON)
option(SINHA_BUILD_BENCHMARKS "Build the benchmark executable" ON)
option(SINHA_BUILD_TOOLS "Build CLI and interop tools" ON)
option(SINHA_BUILD_WEB "Build the Emscripten WebAssembly demo (requires Emscripten)" OFF)
option(SINHA_BUILD_DOCS "Add a docs target when Doxygen is available" OFF)

if(EMSCRIPTEN AND SINHA_BUILD_SHARED)
    message(STATUS "Emscripten build: forcing SINHA_BUILD_SHARED=OFF (static link into the Wasm module)")
    set(SINHA_BUILD_SHARED OFF)
endif()

set(SINHA_SOURCES
    src/sinha/core/gf.cpp
    src/sinha/core/permutation.cpp
    src/sinha/core/sponge.cpp
    src/sinha/core/util.cpp
    src/sinha/util/utf8.cpp
    src/sinha/util/nfc.cpp
    src/sinha/util/nfc_tables.cpp
    src/sinha/encoding/codec.cpp
    src/sinha/encoding/checks.cpp
    src/sinha/hashing/sponge_hash.cpp
    src/sinha/hashing/rolling.cpp
    src/sinha/kdf/romix.cpp
    src/sinha/kdf/passwords.cpp
    src/sinha/cipher/aead.cpp
    src/sinha/rsa/bigint.cpp
    src/sinha/rsa/scrypt.cpp
    src/sinha/rsa/keys.cpp
    src/sinha/rsa/oaep.cpp
    src/sinha/rsa/pss.cpp
    src/sinha/rsa/hybrid.cpp
    src/sinha/jwt/json.cpp
    src/sinha/jwt/claims.cpp
    src/sinha/jwt/codec.cpp
    src/sinha/jwt/keys.cpp
    src/sinha/jwt/revocation.cpp
    src/sinha/jwt/tokens.cpp
    src/sinha/jwt/issuer.cpp
    src/sinha/selftest.cpp
    src/sinha/c_api.cpp
)

set(SINHA_PLATFORM_LIBS "")
if(WIN32)
    list(APPEND SINHA_PLATFORM_LIBS bcrypt)
endif()

function(sinha_configure_target target)
    target_include_directories(${target}
        PUBLIC
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:include>
    )
    target_compile_definitions(${target} PRIVATE SINHA_VERSION="${PROJECT_VERSION}")
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /utf-8 /guard:cf)
        target_link_options(${target} PRIVATE
            /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF)
    elseif(MINGW)
        target_compile_options(${target} PRIVATE
            -Wall -Wextra -Wpedantic -fstack-protector-strong)
        target_link_options(${target} PRIVATE
            -Wl,--dynamicbase -Wl,--nxcompat)
        if(CMAKE_SIZEOF_VOID_P EQUAL 8)
            target_link_options(${target} PRIVATE -Wl,--high-entropy-va)
        endif()
    elseif(EMSCRIPTEN)
        target_compile_options(${target} PRIVATE
            -Wall -Wextra -Wpedantic -fexceptions)
        target_link_options(${target} PRIVATE -fexceptions)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
        if(UNIX AND NOT APPLE)
            target_compile_options(${target} PRIVATE -fstack-protector-strong)
            target_link_options(${target} PRIVATE -Wl,-z,relro -Wl,-z,now)
        endif()
    endif()
endfunction()

if(SINHA_BUILD_SHARED)
    add_library(sinha SHARED ${SINHA_SOURCES})
    target_compile_definitions(sinha PRIVATE SINHA_BUILD_SHARED)
    sinha_configure_target(sinha)
    target_link_libraries(sinha PRIVATE ${SINHA_PLATFORM_LIBS})
    if(MINGW)
        # MinGW's ld does not implement WINDOWS_EXPORT_ALL_SYMBOLS; export the
        # whole C++ API and the C ABI from the DLL explicitly.
        target_link_options(sinha PRIVATE -Wl,--export-all-symbols)
    endif()
    set_target_properties(sinha PROPERTIES
        VERSION ${PROJECT_VERSION}
        SOVERSION 1
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
        LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib
        ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib
    )
    if(WIN32)
        set_target_properties(sinha PROPERTIES PREFIX "")
        if(MINGW)
            # Place sinha.dll next to the executables on Windows.
            set_target_properties(sinha PROPERTIES LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
        endif()
    endif()
    set(SINHA_LINK_TARGET sinha)
else()
    add_library(sinha STATIC ${SINHA_SOURCES})
    sinha_configure_target(sinha)
    target_link_libraries(sinha PUBLIC ${SINHA_PLATFORM_LIBS})
    set_target_properties(sinha PROPERTIES
        OUTPUT_NAME sinha
        ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib
    )
    set(SINHA_LINK_TARGET sinha)
endif()

if(SINHA_BUILD_STATIC AND SINHA_BUILD_SHARED)
    add_library(sinha_static STATIC ${SINHA_SOURCES})
    sinha_configure_target(sinha_static)
    target_compile_definitions(sinha_static PUBLIC SINHA_STATIC)
    target_link_libraries(sinha_static PUBLIC ${SINHA_PLATFORM_LIBS})
    set_target_properties(sinha_static PROPERTIES
        OUTPUT_NAME sinha
        ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib
    )
endif()

if(SINHA_BUILD_TOOLS)
    add_executable(sinha_cli cmd/sinha/main.cpp)
    set_target_properties(sinha_cli PROPERTIES
        OUTPUT_NAME sinha
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
    )
    sinha_configure_target(sinha_cli)
    target_link_libraries(sinha_cli PRIVATE ${SINHA_LINK_TARGET})
    if(WIN32)
        target_link_libraries(sinha_cli PRIVATE shell32)
    elseif(UNIX)
        if(APPLE)
            set_target_properties(sinha_cli PROPERTIES INSTALL_RPATH "@loader_path/../lib")
        else()
            set_target_properties(sinha_cli PROPERTIES INSTALL_RPATH "\$ORIGIN/../lib")
        endif()
    endif()
    add_test(NAME cli_version COMMAND $<TARGET_FILE:sinha_cli> --version)
    set_tests_properties(cli_version PROPERTIES PASS_REGULAR_EXPRESSION "sinha ${PROJECT_VERSION}")

    add_executable(sinha_interop tools/sinha_interop.cpp)
    set_target_properties(sinha_interop PROPERTIES
        OUTPUT_NAME sinha_interop
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
    )
    sinha_configure_target(sinha_interop)
    target_link_libraries(sinha_interop PRIVATE ${SINHA_LINK_TARGET})
endif()

if(SINHA_BUILD_BENCHMARKS)
    add_executable(sinha_bench bench/benchmark.cpp)
    target_include_directories(sinha_bench PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_link_libraries(sinha_bench PRIVATE ${SINHA_LINK_TARGET})
    set_target_properties(sinha_bench PROPERTIES
        OUTPUT_NAME sinha_bench
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
    )
endif()

if(SINHA_BUILD_WEB)
    if(NOT EMSCRIPTEN)
        message(FATAL_ERROR "SINHA_BUILD_WEB=ON requires the Emscripten toolchain (emcmake cmake ...)")
    endif()
    add_executable(sinha_web web/sinha_web.cpp)
    target_include_directories(sinha_web PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_link_libraries(sinha_web PRIVATE ${SINHA_LINK_TARGET})
    target_compile_options(sinha_web PRIVATE -Wall -Wextra -Wpedantic -fexceptions -O3)
    target_link_options(sinha_web PRIVATE
        -fexceptions
        "SHELL:-sMODULARIZE=1"
        "SHELL:-sALLOW_MEMORY_GROWTH=1"
        "SHELL:-sENVIRONMENT=web,worker,node"
        "SHELL:-sEXPORT_NAME=SinhaWeb"
        "SHELL:-sEXPORTED_RUNTIME_METHODS=ccall,cwrap,UTF8ToString"
        "SHELL:-sEXPORTED_FUNCTIONS=_sinha_web_version,_sinha_web_last_error,_sinha_web_hash,_sinha_web_mac,_sinha_web_keygen,_sinha_web_encrypt,_sinha_web_decrypt,_sinha_web_self_test,_sinha_web_free"
    )
    set_target_properties(sinha_web PROPERTIES
        OUTPUT_NAME sinha_web
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/web
    )
    configure_file(${CMAKE_CURRENT_SOURCE_DIR}/web/index.html
                   ${CMAKE_BINARY_DIR}/web/index.html COPYONLY)
    configure_file(${CMAKE_CURRENT_SOURCE_DIR}/web/smoke_node.js
                   ${CMAKE_BINARY_DIR}/web/smoke_node.js COPYONLY)
endif()

if(SINHA_BUILD_TESTS)
    enable_testing()
    foreach(test_name test_core test_rsa test_jwt)
        add_executable(${test_name} tests/${test_name}.cpp)
        target_include_directories(${test_name} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
        target_link_libraries(${test_name} PRIVATE ${SINHA_LINK_TARGET})
        if(NOT MSVC)
            target_compile_options(${test_name} PRIVATE -Wall -Wextra -Wpedantic)
        endif()
        set_target_properties(${test_name} PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
        )
        add_test(NAME ${test_name} COMMAND $<TARGET_FILE:${test_name}>)
    endforeach()

    add_executable(test_c_api tests/test_c_api.c)
    target_include_directories(test_c_api PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_link_libraries(test_c_api PRIVATE ${SINHA_LINK_TARGET})
    if(WIN32 AND NOT MSVC)
        target_link_libraries(test_c_api PRIVATE m)
    endif()
    set_target_properties(test_c_api PROPERTIES
        LINKER_LANGUAGE CXX
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
    )
    add_test(NAME test_c_api COMMAND $<TARGET_FILE:test_c_api>)

    add_test(NAME cli_selftest COMMAND $<TARGET_FILE:sinha_cli> selftest)
endif()

if(MINGW)
    # Ship the MinGW runtime DLLs next to the executables so the Windows
    # loader resolves them from the application directory (not the current
    # directory or an arbitrary PATH entry). 32-bit MinGW uses the DW2
    # unwinder (libgcc_s_dw2-1.dll); 64-bit MinGW uses SEH.
    get_filename_component(_sinha_cc_bin "${CMAKE_CXX_COMPILER}" DIRECTORY)
    set(_sinha_runtime_names libstdc++-6.dll libwinpthread-1.dll libssp-0.dll)
    if(CMAKE_SIZEOF_VOID_P EQUAL 8)
        list(APPEND _sinha_runtime_names libgcc_s_seh-1.dll)
    else()
        list(APPEND _sinha_runtime_names libgcc_s_dw2-1.dll)
    endif()
    foreach(_sinha_runtime ${_sinha_runtime_names})
        set(_sinha_runtime_path "${_sinha_cc_bin}/${_sinha_runtime}")
        if(NOT EXISTS "${_sinha_runtime_path}")
            execute_process(
                COMMAND "${CMAKE_CXX_COMPILER}" "-print-file-name=${_sinha_runtime}"
                OUTPUT_VARIABLE _sinha_runtime_path
                OUTPUT_STRIP_TRAILING_WHITESPACE
                ERROR_QUIET)
        endif()
        if(IS_ABSOLUTE "${_sinha_runtime_path}" AND EXISTS "${_sinha_runtime_path}")
            file(COPY "${_sinha_runtime_path}" DESTINATION "${CMAKE_BINARY_DIR}/bin")
            install(FILES "${_sinha_runtime_path}" DESTINATION ${CMAKE_INSTALL_BINDIR})
        endif()
    endforeach()
endif()

install(TARGETS ${SINHA_LINK_TARGET}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)
if(TARGET sinha_static)
    install(TARGETS sinha_static
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    )
endif()
if(SINHA_BUILD_TOOLS)
    install(TARGETS sinha_cli RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    FILES_MATCHING PATTERN "*.h" PATTERN "*.hpp"
)
if(SINHA_BUILD_DOCS)
    find_package(Doxygen QUIET)
    if(DOXYGEN_FOUND)
        add_custom_target(docs
            COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_CURRENT_SOURCE_DIR}/docs/doxygen
            COMMAND ${DOXYGEN_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/Doxyfile
            WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
            COMMENT "Generating Doxygen HTML documentation"
            VERBATIM
        )
    else()
        message(WARNING "SINHA_BUILD_DOCS=ON but Doxygen was not found; docs target skipped")
    endif()
endif()

install(FILES testdata/core_kat.json DESTINATION ${CMAKE_INSTALL_DATADIR}/sinha)
install(FILES README.md SECURITY.md LICENSE
    DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/sinha
    OPTIONAL
)
