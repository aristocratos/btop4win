// SPDX-License-Identifier: Apache-2.0
// Windows counterpart of upstream's generated config.h

#pragma once

#include <string_view>

#define BTOP_STR2(x) #x
#define BTOP_STR(x) BTOP_STR2(x)

#ifdef BTOP_GIT_COMMIT
constexpr std::string_view GIT_COMMIT        = BTOP_STR(BTOP_GIT_COMMIT);
#else
constexpr std::string_view GIT_COMMIT        = "";
#endif
constexpr std::string_view COMPILER          = "MSVC";
constexpr std::string_view COMPILER_VERSION  = BTOP_STR(_MSC_FULL_VER);
constexpr std::string_view CONFIGURE_COMMAND = "MSBuild btop4win.vcxproj"
#ifdef GPU_SUPPORT
	" GPU_SUPPORT=true"
#endif
#ifdef LHM_Enabled
	" LHM=true"
#endif
	;
