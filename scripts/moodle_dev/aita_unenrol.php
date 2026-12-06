<?php
// Moodle dev helper for docs/v2/MOODLE_DEV.md: unenrol a user from CP260.
// bin/moodle-docker-compose exec webserver php aita_unenrol.php s2
define('CLI_SCRIPT', true);
require(__DIR__ . '/config.php');
$course = $DB->get_record('course', ['shortname' => 'CP260']);
$inst = $DB->get_record('enrol', ['courseid' => $course->id, 'enrol' => 'manual']);
$u = $DB->get_record('user', ['username' => $argv[1]]);
enrol_get_plugin('manual')->unenrol_user($inst, $u->id);
echo "unenrolled {$argv[1]}\n";
