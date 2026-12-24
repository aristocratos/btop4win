#pragma once

#include <filesystem>

namespace Paths {
	std::filesystem::path executable_path();
	std::filesystem::path user_directory();
	void setup(const std::filesystem::path& executable, const std::filesystem::path& user_dir);
}
