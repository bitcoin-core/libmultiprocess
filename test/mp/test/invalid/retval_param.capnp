# Copyright (c) The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

@0xe1b7c5a2d4f60893;

using Cxx = import "/capnp/c++.capnp";
$Cxx.namespace("mp::test::messages");

using Proxy = import "/mp/proxy.capnp";

interface Test $Proxy.wrap("Test") {
    method @0 (arg :Int32 $Proxy.retval) -> ();
}
