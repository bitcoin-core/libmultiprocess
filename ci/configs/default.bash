CI_DESC="CI job using default libraries and tools, running IWYU, and checking tests with Valgrind"
CI_DIR=build-default
export CXXFLAGS="-Werror -Wall -Wextra -Wpedantic -Wundef -Wunused -Wunused-const-variable -Wextra-semi -Wmissing-declarations -Wmissing-noreturn -Wtrailing-whitespace"
CMAKE_ARGS=(
  -DCMAKE_BUILD_TYPE=Debug
  -DMP_ENABLE_IWYU=ON
  "-DCMAKE_TEST_LAUNCHER=valgrind;--error-exitcode=1;--trace-children=yes;--track-origins=yes"
)
BUILD_ARGS=(-k)
