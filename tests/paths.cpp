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

static string read_file(const fs::path& file) {
	std::ifstream input(file);
	assert(input);
	return string(std::istreambuf_iterator<char>(input), {});
}

static void check_migration(const fs::path& alias, const fs::path& package, const fs::path& user) {
	const auto real_exe = package / "btop4win.exe";
	const auto link_config = alias.parent_path() / "btop.conf";
	const auto app_config = package / "btop.conf";
	const auto target = user / "btop4win.conf";
	const string customized = "#? Config file for btop4win v. test\nupdate_ms = 1000\n";
	const string packaged = "#? Config file for btop4win v. test\nupdate_ms = 1500\n";
	const string unix_config = "#? Config file for btop v.1.4.5\nshown_gpus = \"amd\"\n";
	std::ofstream(app_config) << packaged;
	std::ofstream(link_config) << customized;
	fs::permissions(link_config, fs::perms::owner_read);
	assert((fs::status(link_config).permissions() & fs::perms::owner_write) == fs::perms::none);

	// No profile access or migration in portable mode, even via a symlink.
	Paths::setup(alias, {}, true);
	assert(fs::equivalent(Config::conf_file, app_config));
	assert(fs::equivalent(Logger::logfile.parent_path(), package));
	assert(Theme::directories.size() == 1 and fs::equivalent(Theme::directories[0], package / "themes"));
	assert(not fs::exists(user));

	fs::create_directories(user);
	std::ofstream(user / "btop.conf") << unix_config;
	Paths::setup(alias, user, false);
	assert(read_file(target) == customized);
	assert((fs::status(target).permissions() & fs::perms::owner_write) != fs::perms::none);
	assert((fs::status(link_config).permissions() & fs::perms::owner_write) == fs::perms::none);
	vector<string> warnings;
	Config::load(Config::conf_file, warnings);
	assert(warnings.empty() and Config::getI("update_ms") == 1000);
	assert(read_file(user / "btop.conf") == unix_config);
	Paths::setup(real_exe, user, false);
	assert(read_file(target) == customized);
	assert(read_file(link_config) == customized and read_file(app_config) == packaged);

	const auto old = user / "previous";
	fs::create_directories(old);
	std::ofstream(old / "btop.conf") << customized;
	Paths::setup(real_exe, old, false);
	assert(read_file(old / "btop4win.conf") == customized);

	// A legacy candidate must not bypass the header check via an alias.
	const auto shared = user / "shared";
	fs::create_directories(shared);
	std::ofstream(shared / "btop.conf") << unix_config;
	std::ofstream(shared / "btop4win.exe") << "placeholder";
	Paths::setup(shared / "btop4win.exe", shared, false);
	assert(not fs::exists(shared / "btop4win.conf"));
	assert(read_file(shared / "btop.conf") == unix_config);

	const auto imported = user / "imported";
	Paths::import_config(link_config, imported);
	Paths::setup(real_exe, imported, false);
	bool refused = false;
	try { Paths::import_config(app_config, imported); }
	catch (const std::runtime_error&) { refused = true; }
	assert(refused and read_file(imported / "btop4win.conf") == customized);

	fs::permissions(link_config, fs::perms::owner_write, fs::perm_options::add);
	fs::remove(link_config);
	Paths::setup(alias, user / "fallback", false);
	assert(read_file(Config::conf_file) == packaged);
	fs::remove(app_config);
	Paths::setup(real_exe, user / "fresh", false);
	assert(not fs::exists(Config::conf_file));
	Config::load(Config::conf_file, warnings);
	Config::write();
	assert(fs::is_regular_file(Config::conf_file));
}

int main() {
	const auto root = fs::current_path();
	const auto user = root / L"Test \u03a9" / ".config" / "btop";
	const auto package = root / "Package";
	const auto links = root / "Links";
	const auto alias = Paths::executable_path();
	assert(fs::equivalent(alias.parent_path(), links));
	assert(Paths::user_directory().is_absolute());

	check_migration(alias, package, user);
	Paths::setup(alias, user, false);
	assert(Config::conf_file == user / "btop4win.conf" and Logger::logfile == user / "btop4win.log");
	assert(fs::is_directory(user / "themes"));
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
