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
    ignore    => ['10.0.0.1'],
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
    print $fh "\nDestinations     Count      %   cum%\n9.9.9.9 1 50.0 50.0\n";
    close $fh;
    return $f;
}
sub run { system($^X, $bin, '-c', "$dir/test.conf.pl", @_) == 0 or die "run failed: @_" }
sub analyze { run('--analyze', report(@_)) }
sub rules { open my $fh, '<', $ENV{FAKE_IPT} or return ''; local $/; scalar <$fh> }
sub blocked { rules() =~ /-s \Q$_[0]\E -j REJECT/ }

# 1. Два зрізи вище порогу — ще не блокуємо, третій — блокуємо.
analyze('1.1.1.1' => 50, '10.0.0.1' => 40, '2.2.2.2' => 5) for 1 .. 2;
ok(!blocked('1.1.1.1'), 'після 2 зрізів ще не заблоковано');
analyze('1.1.1.1' => 50, '10.0.0.1' => 40, '2.2.2.2' => 5);
ok(blocked('1.1.1.1'), 'після 3 зрізів заблоковано');
ok(!blocked('10.0.0.1'), 'адресу з ignore не заблоковано');
ok(!blocked('2.2.2.2'), 'адресу нижче порогу не заблоковано');

# 2. Серія переривається, якщо адреса зникла зі звіту.
analyze('3.3.3.3' => 30) for 1 .. 2;
analyze('4.4.4.4' => 30);
analyze('3.3.3.3' => 30);
ok(!blocked('3.3.3.3'), 'перерваний ряд не призводить до блокування');

# 3. Розблокування після 3 зрізів нижче порогу.
analyze('1.1.1.1' => 1, '4.4.4.4' => 1) for 1 .. 2;
ok(blocked('1.1.1.1'), 'після 2 зрізів нижче порогу ще заблоковано');
analyze('1.1.1.1' => 1);
ok(!blocked('1.1.1.1'), 'після 3 зрізів нижче порогу розблоковано');

# 4. Динамічна зміна порогу: при threshold=50 частка 30% не блокується.
run('--set', 'threshold=50');
analyze('5.5.5.5' => 30) for 1 .. 3;
ok(!blocked('5.5.5.5'), 'threshold=50: 30% не блокується');
run('--reset', 'threshold');
analyze('5.5.5.5' => 30) for 1 .. 3;
ok(blocked('5.5.5.5'), 'після --reset threshold=7: 30% блокується');

# 5. Динамічний ignore.
run('--ignore-add', '6.6.6.6', '--comment', 'тест');
analyze('6.6.6.6' => 90) for 1 .. 3;
ok(!blocked('6.6.6.6'), 'динамічний ignore працює');
run('--ignore-del', '6.6.6.6');
analyze('6.6.6.6' => 90) for 1 .. 3;
ok(blocked('6.6.6.6'), 'після --ignore-del блокується');

# 6. --dry-run нічого не змінює.
my $before = rules();
run('-n', '--analyze', report('7.7.7.7' => 90)) for 1 .. 3;
is(rules(), $before, '--dry-run не змінює iptables');

# 7. "Мовчун": cooldown=0 — розблокування, щойно адреса відсутня у звіті.
run('--set', 'cooldown=0');
analyze('8.8.4.4' => 1);
ok(!blocked('5.5.5.5') && !blocked('6.6.6.6'), 'мовчунів розблоковано після cooldown');

# 8. Журнал містить причини.
open my $lf, '<', "$dir/dnstop_actions.log" or die;
my $log = do { local $/; <$lf> };
like($log, qr/BLOCK 1\.1\.1\.1: 50\.0% of queries .* >= threshold 7% in 3 consecutive windows/, 'причина BLOCK у журналі');
like($log, qr/UNBLOCK 1\.1\.1\.1: 1\.0% of queries < threshold 7%/, 'причина UNBLOCK у журналі');
like($log, qr/UNBLOCK 5\.5\.5\.5: no queries for \d+s \(cooldown 0s\)/, 'причина UNBLOCK мовчуна у журналі');
like($log, qr/CONFIG threshold changed from 7 to 50 by /, 'зміна конфігурації у журналі');

done_testing();
