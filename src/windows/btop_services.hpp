// SPDX-License-Identifier: Apache-2.0
// Windows services shown in the proc box, free of <windows.h> on purpose.

#pragma once

#include <string>
#include <vector>

#include "../btop_shared.hpp"

namespace Services {
	extern const std::vector<std::string> sort_vector;
	extern const std::vector<std::string> start_types;

	enum class Action { Start, Stop, Pause, Continue };

	//? Configuration of the service in the detailed box
	struct service_config {
		std::string description, owner, start;
		bool can_pause{};
	};

	//* Get all services as a process list: name, cmd = caption, user = status and ppid = pid of the service process.
	//* Pids are made up since stopped services have none and running services can share a process
	auto collect(const std::vector<Proc::proc_info>& procs) -> std::vector<Proc::proc_info>&;

	service_config get_config(const std::string& name);

	//* What start/stop or pause/continue would do right now
	Action next_action(const std::string& name, bool pause);

	//* Return 0 or a Windows error code
	unsigned long control(const std::string& name, Action action);
	unsigned long set_start(const std::string& name, const std::string& start_type);

	std::string error_text(unsigned long error);
}
