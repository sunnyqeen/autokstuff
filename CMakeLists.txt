cmake_minimum_required(VERSION 3.5)

project(autokstuff C)

set(SHELLCORE_BRIDGE_ASM smp/sm_shellcore_bridge.S)
set_source_files_properties(${SHELLCORE_BRIDGE_ASM} PROPERTIES
    LANGUAGE C
    COMPILE_FLAGS "-x assembler-with-cpp")

add_executable(autokstuff
    main.c
    kstuff_toggle.c
    smp/sm_kstuff.c
    smp/sm_fan.c
    smp/sm_shellcore_hooks.c
    smp/sm_shellcore_offsets.c
    smp/sm_shellcore_remote.c
    smp/sm_shellcore_service.c
    ${SHELLCORE_BRIDGE_ASM}
)
target_include_directories(autokstuff PRIVATE smp)
target_link_libraries(autokstuff PRIVATE
    SceSystemService
    SceUserService
    pthread
)
set_target_properties(autokstuff PROPERTIES OUTPUT_NAME autokstuff.elf)
