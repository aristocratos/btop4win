#include <memory>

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
		if (FAILED(hr)) return {};
		return fs::path(profile.get()) / ".config" / "btop";
	}

	void setup(const fs::path& executable, const fs::path& user_dir) {
		const auto launch_dir = executable.parent_path();
		std::error_code ec;
		const auto app_dir = fs::canonical(executable, ec).parent_path();

		// Keep the original config and log locations even when launched through a link.
		Config::conf_dir = launch_dir;
		Config::conf_file = launch_dir / "btop.conf";
		Logger::logfile = launch_dir / "btop.log";

		// Preserve themes installed beside a command link before looking for bundled themes.
		Theme::directories.clear();
		if (not user_dir.empty()) Theme::directories.push_back(user_dir / "themes");
		Theme::directories.push_back(launch_dir / "themes");
		if (not app_dir.empty() and not fs::equivalent(launch_dir, app_dir, ec))
			Theme::directories.push_back(app_dir / "themes");
	}
}
