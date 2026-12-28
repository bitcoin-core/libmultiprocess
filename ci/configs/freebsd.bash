CI_DESC="CI config for FreeBSD"
CI_DIR=build-freebsd
export CXXFLAGS="-Werror -Wall -Wextra -Wpedantic -Wunused -Wunused-const-variable -Wno-c++23-lambda-attributes"
# Turn off C++ module scanning, which fails because clang-scan-deps is not
# installed. Can be dropped when https://gitlab.kitware.com/cmake/cmake/-/work_items/27228
# is fixed.
CMAKE_ARGS=(-G Ninja -DCMAKE_CXX_SCAN_FOR_MODULES=OFF)
BUILD_ARGS=(-k 0)
