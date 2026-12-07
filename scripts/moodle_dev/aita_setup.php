<?php
// Moodle dev helper for docs/v2/MOODLE_DEV.md: copy into the Moodle root and run with
// bin/moodle-docker-compose exec webserver php aita_setup.php [course-shortname]
// The course defaults to CP260 and is created if missing; pass its current
// short name if it was renamed in Moodle, or a new course is created.
define('CLI_SCRIPT', true);
require(__DIR__ . '/config.php');
require_once($CFG->dirroot . '/user/lib.php');
require_once($CFG->dirroot . '/course/lib.php');
require_once($CFG->dirroot . '/enrol/manual/lib.php');
set_config('curlsecurityblockedhosts', '');
set_config('curlsecurityallowedport', '');
$users = [['prof', 'Prof', 'Teacher', 'prof@example.com', 'editingteacher'],
          ['s1', 'Student', 'One', 's1@example.com', 'student'],
          ['s2', 'Student', 'Two', 's2@example.com', 'student']];
$shortname = $argv[1] ?? 'CP260';
$course = $DB->get_record('course', ['shortname' => $shortname]);
if (!$course) {
    $course = create_course((object)['fullname' => 'CP260 Robotics', 'shortname' => $shortname, 'category' => 1]);
    echo "created course {$shortname}\n";
}
$plugin = enrol_get_plugin('manual');
$inst = $DB->get_record('enrol', ['courseid' => $course->id, 'enrol' => 'manual']);
foreach ($users as [$un, $fn, $ln, $em, $role]) {
    $u = $DB->get_record('user', ['username' => $un]);
    if (!$u) {
        $id = user_create_user((object)['username' => $un, 'firstname' => $fn, 'lastname' => $ln, 'email' => $em,
            'password' => 'Test-1234', 'auth' => 'manual', 'confirmed' => 1, 'mnethostid' => $CFG->mnet_localhost_id]);
        $u = $DB->get_record('user', ['id' => $id]);
    }
    $rid = $DB->get_field('role', 'id', ['shortname' => $role]);
    $plugin->enrol_user($inst, $u->id, $rid);
    echo "$un ($role) enrolled\n";
}
echo "course id {$course->id}\n";
