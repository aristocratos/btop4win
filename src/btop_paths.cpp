#include <memory>
#include <fstream>
#include <iostream>

#include <btop_paths.hpp>
#include <btop_tools.hpp>
#include <btop_config.hpp>
#include <btop_theme.hpp>
#include <shlobj.h>

namespace fs = std::filesystem;

namespace Paths {
	fs::path executable_path() {
		std::wstring buffer(MAX_PATH, L'\0');
		for (;;) {
			const auto length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
			if (length == 0)
				throw std::system_error(GetLastError(), std::system_category(), "GetModuleFileNameW");
			if (length < buffer.size()) {
				buffer.resize(length);
				return buffer;
			}
			buffer.resize(buffer.size() * 2);
		}
	}

	fs::path user_directory() {
		PWSTR path = nullptr;
		const auto hr = SHGetKnownFolderPath(FOLDERID_Profile, 0, nullptr, &path);
		std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> profile(path, CoTaskMemFree);
		if (FAILED(hr)) throw std::system_error(hr, std::system_category(), "Cannot find the Windows profile");
		return fs::path(profile.get()) / ".config" / "btop";
	}

	// Only the earlier Windows layout used this header. Never adopt a shared Unix btop.conf.
	static bool windows_config(const fs::path& file) {
		std::ifstream input(file);
		std::string header;
		return std::getline(input, header) and header.starts_with("#? Config file for btop4win v.");
	}

	static bool copy_config(const fs::path& source, const fs::path& target) {
		if (not fs::copy_file(source, target, fs::copy_options::skip_existing)) return false;
		// Windows preserves the source's read-only attribute. Only change a newly created copy.
		fs::permissions(target, fs::perms::owner_write, fs::perm_options::add);
		return true;
	}

	void import_config(const fs::path& source, const fs::path& user_dir) {
		if (not fs::is_regular_file(source)) throw std::runtime_error("Expected a configuration file");
		fs::create_directories(user_dir);
		if (not copy_config(source, user_dir / "btop4win.conf"))
			throw std::runtime_error("User configuration already exists");
	}

	void setup(const fs::path& executable, const fs::path& user_dir, bool portable) {
		const auto launch_dir = executable.parent_path();
		std::error_code ec;
		auto app_dir = fs::canonical(executable, ec).parent_path();
		if (ec) {
			if (portable) throw fs::filesystem_error("Cannot resolve executable", executable, ec);
			app_dir = launch_dir;
		}
		if (portable) {
			Config::conf_dir = app_dir;
			Config::conf_file = app_dir / "btop.conf";
			Logger::logfile = app_dir / "btop.log";
			Theme::directories = { app_dir / "themes" };
			return;
		}

		Config::conf_dir = user_dir;
		Config::conf_file = user_dir / "btop4win.conf";
		Logger::logfile = user_dir / "btop4win.log";
		fs::create_directories(user_dir);
		if (not fs::exists(Config::conf_file)) {
			const auto previous = user_dir / "btop.conf";
			if (windows_config(previous))
				copy_config(previous, Config::conf_file);
			else {
				for (const auto& dir : { launch_dir, app_dir }) {
					const auto legacy = dir / "btop.conf";
					// A link or executable can itself live in the shared profile directory.
					if (fs::is_regular_file(legacy) and not fs::equivalent(legacy, previous, ec)) {
						copy_config(legacy, Config::conf_file);
						break;
					}
				}
			}
		}

		fs::create_directory(user_dir / "themes", ec);
		if (ec) std::cerr << "Cannot create personal theme directory: " << ec.message() << std::endl;

		// Preserve themes installed beside a command link before looking for bundled themes.
		Theme::directories = { user_dir / "themes", launch_dir / "themes" };
		if (not fs::equivalent(launch_dir, app_dir, ec))
			Theme::directories.push_back(app_dir / "themes");
	}
}
