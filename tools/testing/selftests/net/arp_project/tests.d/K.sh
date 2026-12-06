# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# T32 how_to_use and how_to_use_ko fit in a page and end where the text ends
# Sourced by arp_project_tests.sh with ARPT=K. Uses its functions.
EN=$(wc -c < $AP/how_to_use)
KO=$(wc -c < $AP/how_to_use_ko)
ENL=$(tail -n1 $AP/how_to_use)
KOL=$(tail -n1 $AP/how_to_use_ko)
ENZ=$(tail -c1 $AP/how_to_use | od -An -c | tr -d ' ')
KOZ=$(tail -c1 $AP/how_to_use_ko | od -An -c | tr -d ' ')
say "how_to_use $EN bytes, last line: $ENL"
say "how_to_use_ko $KO bytes, last line: $KOL"
tail -n3 $AP/how_to_use
tail -n3 $AP/how_to_use_ko
check 32 "how_to_use and how_to_use_ko under 4096 bytes and not cut short" \
	bash -c "[ $EN -lt 4096 ] && [ $KO -lt 4096 ] &&
		[ '$ENL' = 'The same thing in Korean is in how_to_use_ko.' ] &&
		[ '$KOL' = '  https://github.com/jollaman999/ubuntu-kernel/blob/master/Documentation/translations/ko_KR/networking/arp_project.rst' ] &&
		[ '$ENZ' = '\n' ] && [ '$KOZ' = '\n' ]"
