#!/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
function print_time(){
	NW_TIME=$(date | grep $1 | awk '{printf $5}')
	MATCH_TIME=$(echo "${NW_TIME%%:*}")
	VAL_TRIGGER=$(echo "${MATCH_TIME#0}")
	echo $VAL_TRIGGER
}

AM_DESIRED=7
PM_DESIRED=11
LXC=("104" "116")

print_time PM
# Empty hour (other half of the day) falls back to a non-matching value.
[ -z $VAL_TRIGGER ] && VAL_TRIGGER=$((PM_DESIRED+1))
if [ $VAL_TRIGGER -eq $PM_DESIRED ]; then
	for i in "${!LXC[@]}"; do pct stop "${LXC[$i]}"; done
fi

print_time AM
[ -z $VAL_TRIGGER ] && VAL_TRIGGER=$((AM_DESIRED+1)) 
if [ $VAL_TRIGGER -eq $AM_DESIRED ]; then
	for i in "${!LXC[@]}"; do pct start "${LXC[$i]}"; done
fi
