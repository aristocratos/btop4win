// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <vector>

#include "../btop_shared.hpp"

namespace Gpu {
	extern std::vector<gpu_info> gpus;

	//* Detect GPUs of all vendors in config value shown_gpus
	void init();
}
