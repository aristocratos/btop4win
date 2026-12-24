#include <cassert>
#include <cstdlib>
#include <fstream>
#include <btop_shared.hpp>
#include <btop_tools.hpp>
#include <btop_config.hpp>
#include <btop_theme.hpp>
#include <btop_paths.hpp>

namespace fs = std::filesystem;

// Stand in for UI state referenced by the config and terminal modules.
namespace Global {
	const string Version = "test";
	atomic<bool> quitting, resized;
	string exit_error_msg;
}
namespace Cpu { int min_width, min_height; }
namespace Mem { int min_width, min_height; }
namespace Net { int min_height; }
namespace Proc {
	int min_width, min_height, selected_pid, start, selected, selected_depth;
	bool shown;
	string selected_name, selected_status;
}
atomic<bool> Runner::active;
void clean_quit(int) { std::abort(); }

static void check_color(const string& name, int red) {
	Config::set("color_theme", name);
	Theme::setTheme();
	assert(Theme::dec("main_fg")[0] == red);
}

int main() {
	const auto root = fs::current_path();
	const auto user = root / L"Test \u03a9" / ".config" / "btop";
	const auto package = root / "Package";
	const auto links = root / "Links";
	const auto alias = Paths::executable_path();
	assert(fs::equivalent(alias.parent_path(), links));
	assert(Paths::user_directory().is_absolute());

	Paths::setup(alias, user);
	assert(Config::conf_file == links / "btop.conf" and Logger::logfile == links / "btop.log");
	assert(not fs::exists(user));
	fs::create_directories(user / "themes");
	const auto personal = user / "themes" / "My.Blue.THEME";
	const auto legacy = links / "themes" / "my.blue.theme";
	std::ofstream(personal) << "theme[main_fg]=\"#112233\"";
	std::ofstream(legacy) << "theme[main_fg]=\"#223344\"";
	std::ofstream(package / "themes" / "my.blue.theme") << "theme[main_fg]=\"#334455\"";
	std::ofstream(package / "themes" / "My.Blue.theme.theme") << "theme[main_fg]=\"68 85 102\"";
	std::ofstream(package / "themes" / "TTY.theme") << "theme[main_fg]=\"#ffffff\"";

	Theme::updateThemes();
	assert(Theme::themes.size() == 4);
	check_color("My.Blue", 17);
	const auto lock = CreateFileW(personal.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
	assert(lock != INVALID_HANDLE_VALUE);
	check_color("My.Blue", 34);
	CloseHandle(lock);
	check_color(R"(C:\old\my.blue.theme)", 17);
	assert(Theme::currentTheme() == "My.Blue");
	check_color("My.Blue.theme", 68);
	std::ofstream(personal) << "theme[main_fg]=\"bad bad bad\"";
	check_color("My.Blue", 34);
	fs::remove(legacy);
	check_color("My.Blue", 51);
	std::ofstream(personal) << "theme[main_fg]=\"999999999999 0 0\"";
	check_color("My.Blue", 51);
	std::ofstream(personal) << "theme[main_fg]=\"#invalid\"";
	check_color("My.Blue", 51);
	fs::remove(personal);
	Theme::updateThemes();
	check_color("my.blue", 51);

	Config::set("color_theme", Theme::currentTheme());
	Config::write();
	Config::set("color_theme", string("Default"));
	vector<string> warnings;
	Config::load(Config::conf_file, warnings);
	assert(warnings.empty() and Config::getS("color_theme") == "my.blue");

	Theme::directories = { Config::conf_file, root / "absent" };
	Theme::updateThemes();
	assert(Theme::themes.size() == 2 and Theme::currentTheme() == "Default");
	Theme::setTheme();
	assert(Config::getS("color_theme") == "my.blue");

	// Exercise the real bundled themes, including two-digit hex and empty gradient stops.
	Theme::directories = { root / "Bundled" };
	Theme::updateThemes();
	assert(Theme::themes.size() > 2);
	Logger::set("WARNING");
	for (const auto& name : Theme::themes) {
		Config::set("color_theme", name);
		Theme::setTheme();
	}
	assert(not fs::exists(Logger::logfile));
}
