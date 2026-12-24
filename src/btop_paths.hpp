#pragma once

#include <filesystem>

namespace Paths {
	std::filesystem::path executable_path();
	std::filesystem::path user_directory();
	void import_config(const std::filesystem::path& source, const std::filesystem::path& user_dir);
	void setup(const std::filesystem::path& executable, const std::filesystem::path& user_dir, bool portable);
}
