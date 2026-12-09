#!/usr/bin/perl
# Тести логіки рішень (BLOCK/UNBLOCK) на синтетичних звітах dnstop.
# Запуск: prove -v t/
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use Cwd qw(abs_path);
use File::Basename qw(dirname);

my $root = abs_path(dirname(__FILE__) . '/..');
my $bin  = "$root/dnstop-analyzer";
my $dir  = tempdir(CLEANUP => 1);

$ENV{PATH}     = "$root/t/bin:$ENV{PATH}";
$ENV{FAKE_IPT} = "$dir/rules";

open my $c, '>', "$dir/test.conf.pl" or die;
print $c <<"CONF";
{
    work_dir  => '$dir',
    lock_file => '$dir/lock',
    use_sudo  => 0,
    threshold => 7,
    streak    => 3,
    cooldown  => 600,
    ignore    => ['192.0.2.10'],
}
CONF
close $c;

my $n = 0;
sub report {
    my (%src) = @_;
    my $f = sprintf "%s/dns-20261209%06d.pcap.txt", $dir, ++$n;
    open my $fh, '>', $f or die;
    print $fh "Sources          Count      %   cum%\n------------ --------- ------ ------\n";
    my $cum = 0;
    for my $ip (sort { $src{$b} <=> $src{$a} } keys %src) {
        $cum += $src{$ip};
        printf $fh "%-15s %9d %6.1f %6.1f\n", $ip, $src{$ip} * 10, $src{$ip}, $cum;
    }
    print $fh "\nDestinations     Count      %   cum%\n203.0.113.9 1 50.0 50.0\n";
    close $fh;
    return $f;
}
sub run { system($^X, $bin, '-c', "$dir/test.conf.pl", @_) == 0 or die "run failed: @_" }
sub analyze { run('--analyze', report(@_)) }
sub rules { open my $fh, '<', $ENV{FAKE_IPT} or return ''; local $/; scalar <$fh> }
sub blocked { rules() =~ /-s \Q$_[0]\E -j REJECT/ }

# 1. Два зрізи вище порогу — ще не блокуємо, третій — блокуємо.
analyze('203.0.113.1' => 50, '192.0.2.10' => 40, '203.0.113.2' => 5) for 1 .. 2;
ok(!blocked('203.0.113.1'), 'після 2 зрізів ще не заблоковано');
analyze('203.0.113.1' => 50, '192.0.2.10' => 40, '203.0.113.2' => 5);
ok(blocked('203.0.113.1'), 'після 3 зрізів заблоковано');
ok(!blocked('192.0.2.10'), 'адресу з ignore не заблоковано');
ok(!blocked('203.0.113.2'), 'адресу нижче порогу не заблоковано');

# 2. Серія переривається, якщо адреса зникла зі звіту.
analyze('203.0.113.3' => 30) for 1 .. 2;
analyze('203.0.113.4' => 30);
analyze('203.0.113.3' => 30);
ok(!blocked('203.0.113.3'), 'перерваний ряд не призводить до блокування');

# 3. Розблокування після 3 зрізів нижче порогу.
analyze('203.0.113.1' => 1, '203.0.113.4' => 1) for 1 .. 2;
ok(blocked('203.0.113.1'), 'після 2 зрізів нижче порогу ще заблоковано');
analyze('203.0.113.1' => 1);
ok(!blocked('203.0.113.1'), 'після 3 зрізів нижче порогу розблоковано');

# 4. Динамічна зміна порогу: при threshold=50 частка 30% не блокується.
run('--set', 'threshold=50');
analyze('203.0.113.5' => 30) for 1 .. 3;
ok(!blocked('203.0.113.5'), 'threshold=50: 30% не блокується');
run('--reset', 'threshold');
analyze('203.0.113.5' => 30) for 1 .. 3;
ok(blocked('203.0.113.5'), 'після --reset threshold=7: 30% блокується');

# 5. Динамічний ignore.
run('--ignore-add', '203.0.113.6', '--comment', 'тест');
analyze('203.0.113.6' => 90) for 1 .. 3;
ok(!blocked('203.0.113.6'), 'динамічний ignore працює');
run('--ignore-del', '203.0.113.6');
analyze('203.0.113.6' => 90) for 1 .. 3;
ok(blocked('203.0.113.6'), 'після --ignore-del блокується');

# 6. --dry-run нічого не змінює.
my $before = rules();
run('-n', '--analyze', report('203.0.113.7' => 90)) for 1 .. 3;
is(rules(), $before, '--dry-run не змінює iptables');

# 7. "Мовчун": cooldown=0 — розблокування, щойно адреса відсутня у звіті.
run('--set', 'cooldown=0');
analyze('203.0.113.8' => 1);
ok(!blocked('203.0.113.5') && !blocked('203.0.113.6'), 'мовчунів розблоковано після cooldown');

# 8. Журнал містить причини.
open my $lf, '<', "$dir/dnstop_actions.log" or die;
my $log = do { local $/; <$lf> };
like($log, qr/BLOCK 203\.0\.113\.1: 50\.0% of queries .* >= threshold 7% in 3 consecutive windows/, 'причина BLOCK у журналі');
like($log, qr/UNBLOCK 203\.0\.113\.1: 1\.0% of queries < threshold 7%/, 'причина UNBLOCK у журналі');
like($log, qr/UNBLOCK 203\.0\.113\.5: no queries for \d+s \(cooldown 0s\)/, 'причина UNBLOCK мовчуна у журналі');
like($log, qr/CONFIG threshold changed from 7 to 50 by /, 'зміна конфігурації у журналі');

done_testing();
