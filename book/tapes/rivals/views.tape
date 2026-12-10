# Make the screenshots of the terminal views of three published fixes:
# `just rival-views`. Each view opens in `less`, as a long one would, and the
# screenshot is its first screen. The addresses are those of
# hereticus-cli/tests/truth_cves.rs, and the after side of each is where
# `hereticus` pairs the function. fixtures/views/radiff2.sh runs radiff2.
Output "/tmp/hereticus-rival-views.gif"
Set Shell bash
Set FontSize 14
Set Width 1600
Set Height 1000
Set Padding 10
Set Theme "Catppuccin Mocha"
Hide
Type "export PATH=$PWD/target/x86_64-unknown-linux-musl/release:$PATH c=$HOME/.cache"
Enter
Type "export LESS=-RSc && clear"
Enter
Show

Type "hereticus --color always --view hil --diff sub_4a3c $c/hereticus-openwrt-cve/24.10.3/armsr-armv8/sbin/ubusd $c/hereticus-openwrt-cve/24.10.4/armsr-armv8/sbin/ubusd | less"
Enter
Sleep 3s
Screenshot "book/src/images/rivals/ubusd-hereticus.png"
Sleep 500ms
Type "q"
Type "fixtures/views/radiff2.sh -A -m a -g 0x4a3c,0x49a0 $c/hereticus-openwrt-cve/24.10.3/armsr-armv8/sbin/ubusd $c/hereticus-openwrt-cve/24.10.4/armsr-armv8/sbin/ubusd | less"
Enter
Sleep 20s
Screenshot "book/src/images/rivals/ubusd-radiff2.png"
Sleep 500ms
Type "q"

Type "hereticus --color always --view hil --diff sub_15048 $c/hereticus-openwrt-cve/24.10.4/armsr-armv8/usr/sbin/dropbear $c/hereticus-openwrt-cve/24.10.5/armsr-armv8/usr/sbin/dropbear | less"
Enter
Sleep 3s
Screenshot "book/src/images/rivals/dropbear-hereticus.png"
Sleep 500ms
Type "q"
Type "fixtures/views/radiff2.sh -A -m a -g 0x15048,0x1513c $c/hereticus-openwrt-cve/24.10.4/armsr-armv8/usr/sbin/dropbear $c/hereticus-openwrt-cve/24.10.5/armsr-armv8/usr/sbin/dropbear | less"
Enter
Sleep 40s
Screenshot "book/src/images/rivals/dropbear-radiff2.png"
Sleep 500ms
Type "q"

Type "hereticus --color always --view hil --diff sub_1dc28 $c/hereticus-mikrotik/7.24.1/arm/nova/bin/btest $c/hereticus-mikrotik/7.24.2/arm/nova/bin/btest | less"
Enter
Sleep 3s
Screenshot "book/src/images/rivals/btest-hereticus.png"
Sleep 500ms
Type "q"
Type "fixtures/views/radiff2.sh -A -m a -g 0x1dc28,0x1dc44 $c/hereticus-mikrotik/7.24.1/arm/nova/bin/btest $c/hereticus-mikrotik/7.24.2/arm/nova/bin/btest | less"
Enter
Sleep 30s
Screenshot "book/src/images/rivals/btest-radiff2.png"
Sleep 500ms
Type "q"
