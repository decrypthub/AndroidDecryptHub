cmake_minimum_required(VERSION 3.22)
project(adh_vmp_benchmark C ASM)
set(CMAKE_C_STANDARD 11)

set(VMP_OLLVM_FLAGS "" CACHE STRING "Optional OLLVM/Hikari flags e.g. -mllvm -fla -mllvm -bcf")

set(VMP_CORE_SRCS
    src/vmp_crypto_priv.c
    src/vmp_l1_obf.c
    src/vmp_l2_x30_wb.c
    src/vmp_l3_vm.c
    src/vmp_l4_chain.c
)

add_library(adhvmp_bench SHARED ${VMP_CORE_SRCS} src/vmp_jni.c)
target_include_directories(adhvmp_bench PRIVATE src)
target_compile_options(adhvmp_bench PRIVATE -O2 -Wall -Wextra -fno-omit-frame-pointer)
if(VMP_OLLVM_FLAGS)
    separate_arguments(VMP_OLLVM_LIST UNIX_COMMAND "${VMP_OLLVM_FLAGS}")
    target_compile_options(adhvmp_bench PRIVATE ${VMP_OLLVM_LIST})
endif()

add_executable(adh_vmp_bench_cli ${VMP_CORE_SRCS} src/vmp_cli_main.c)
target_include_directories(adh_vmp_bench_cli PRIVATE src)
target_compile_options(adh_vmp_bench_cli PRIVATE -O2 -Wall -Wextra -fPIE -fno-omit-frame-pointer)
target_link_options(adh_vmp_bench_cli PRIVATE -pie)
if(VMP_OLLVM_FLAGS)
    target_compile_options(adh_vmp_bench_cli PRIVATE ${VMP_OLLVM_LIST})
endif()
