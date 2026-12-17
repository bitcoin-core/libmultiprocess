// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef MP_TEST_COMMON_H
#define MP_TEST_COMMON_H

#include <kj/debug.h>
#include <mp/proxy-io.h>

namespace mp {
namespace test {

//! Default event loop log handler used by tests. Logs all messages.
inline void DefaultLogHandler(LogMessage log)
{
    // Info logs are not printed by default, but will be shown with `mptest --verbose`
    KJ_LOG(INFO, log.level, log.message);
}

} // namespace test
} // namespace mp

#endif // MP_TEST_COMMON_H
