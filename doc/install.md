# libmultiprocess Installation

Installation currently requires Cap'n Proto 0.9 or higher:

```sh
apt install libcapnp-dev capnproto
brew install capnp cmake
dnf install capnproto
```

Installation steps are:

```sh
mkdir build
cd build
cmake ..
make
make check # Optionally build and run tests
make install
```

To build with libmultiprocess in a CMake project can specify:

```cmake
find_package(Libmultiprocess)
target_capnp_sources(mytarget ${CMAKE_CURRENT_SOURCE_DIR} myschema.capnp)
```

Which will locate the libmultiprocess cmake package, and call the
`target_capnp_sources` function to generate C++ files and link them into a
library or executable target. See `example/CMakeLists.txt` for a complete
example.

To build with libmultiprocess in a non-CMake project can use installed
`<prefix>/include/mpgen.mk` Makefile rule to generate C++ files, and
`<prefix>/lib/pkgconfig/libmultiprocess.pc` pkg-config definition to link
against the runtime library.

For cross-compilation, it may be useful to build the runtime library and code
generation binaries separately, which can be done with:

```sh
make install-bin # install bin/mpgen and related files
make install-lib # install lib/libmultiprocess.a and related files
```

It is also possible to import CMake targets separately with:

```cmake
find_package(Libmultiprocess COMPONENTS Bin)
find_package(Libmultiprocess COMPONENTS Lib)
```

## CMake versions

The build requires CMake 3.12 or newer, and uses the
[policies](https://cmake.org/cmake/help/latest/manual/cmake-policies.7.html) of
the running CMake version up to 4.3, as set by
`cmake_minimum_required(VERSION 3.12...4.3)` in `CMakeLists.txt`. CI tests both
ends of this range: the `olddeps` job uses CMake 3.12 and the `newdeps` job uses
CMake 4.3. When either number changes, the matching CI config should change
with it.

When libmultiprocess is included in a parent project with `add_subdirectory()`
and the parent has already called `cmake_minimum_required()` with version 3.12
or newer, libmultiprocess uses the parent's policy settings instead of setting
its own. Projects choose policy versions differently: the CMake documentation
recommends raising the policy version as new CMake versions are tested, while
Bitcoin Core sets its policy version to its minimum CMake version, 3.22, so its
policy settings are the same with every CMake version it supports. Inheriting the
parent's settings lets the parent apply one choice to its whole build.
