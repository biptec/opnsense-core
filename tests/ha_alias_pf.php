<?php
// Exercise the real decision functions without loading the CLI or touching PF.
$dir = sys_get_temp_dir() . '/ha306-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
register_shutdown_function(function () use ($dir) {
    foreach (glob("$dir/*") as $path) {
        unlink($path);
    }
    rmdir($dir);
});
function check($ok, $why)
{
    if (!$ok) {
        throw new RuntimeException($why);
    }
}
foreach (['filter', 'interfaces', 'system', 'util'] as $name) {
    touch("$dir/$name.inc");
}
set_include_path($dir);
require_once __DIR__ . '/../src/etc/inc/xmlrpc/legacy.inc';
$source = file_get_contents(__DIR__ . '/../src/etc/rc.filter_synchronize');
$start = strpos($source, 'function ha_sync_alias_pf_reloaded(');
$end = strpos($source, 'function ha_sync_restart_services(');
check($start !== false && $end > $start, 'missing sender decision');
file_put_contents("$dir/sender.php", "<?php\n" . substr($source, $start, $end - $start));
require "$dir/sender.php";

function configd_run($command)
{
    global $reply, $calls;
    $calls[] = $command;
    return $reply;
}
function filter_configure()
{
    configd_run('filter reload');
}
$aliases = ['aliases' => ['services' => ['pf']]];
$calls = [];
$reply = "OK\n";
$ack = filter_configure_xmlrpc(['aliases']);
check(ha_sync_alias_pf_reloaded($aliases, $ack), 'missing acknowledgement');
check($calls === ['filter reload'], 'expected exactly one reload');
check(!ha_sync_alias_pf_reloaded($aliases, true), 'old peer lost service pass');
check(!ha_sync_alias_pf_reloaded($aliases + ['rules' => []], $ack), 'mixed phase');
check(!ha_sync_alias_pf_reloaded(['virtualip' => []], $ack), 'VIP phase');
check(filter_configure_xmlrpc(['aliases', 'rules']) === true, 'mixed receiver contract');
$aliases['aliases']['sync_finalize'] = 'future_hook';
check(!ha_sync_alias_pf_reloaded($aliases, $ack), 'post-configuration changes');
unset($aliases['aliases']['sync_finalize']);
foreach (['Error (1)', '', 'not OK'] as $reply) {
    try {
        ha_sync_alias_pf_reloaded($aliases, filter_configure_xmlrpc(['aliases']));
    } catch (RuntimeException $error) {
        continue;
    }
    throw new RuntimeException('failed reload accepted');
}
echo "alias PF acknowledgement tests passed\n";
