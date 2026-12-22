// SPDX-License-Identifier: Apache-2.0
// Optional CPU temperatures from LibreHardwareMonitor, free of <windows.h> on purpose.

#pragma once

#include <string>
#include <vector>

namespace Lhm {
	struct readings {
		int package{};			//? 0 if missing
		std::vector<int> cores;	//? Cores on Intel, CCDs on AMD
		int temp_max{};			//? Only from the report
	};

	//* Start monitoring if CPPdll.dll from https://github.com/aristocratos/LHM-CppExport is next to the executable.
	//* Waits for the first values and returns false if there are none
	bool init();

	//* Latest values, updated in the background since a query can take longer than an update
	readings get();

	//* Parse lines of "<sensor>\t<type>\t<value>"
	readings parse(const std::string& values);

	//* TjMax from the report, 0 if missing
	int parse_temp_max(const std::string& report);
}
