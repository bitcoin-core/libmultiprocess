# Copyright (c) The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

@0xb4d92f6e81c3a75d;

using Cxx = import "/capnp/c++.capnp";
$Cxx.namespace("mp::test::messages");

using Proxy = import "/mp/proxy.capnp";

interface Test $Proxy.wrap("Test") {
    method @0 () -> (result :Int32, value :Int32 $Proxy.retval);
}
