#!/bin/bash
subtitle_folder=/mnt/storage/data/media

for i in $(ls $subtitle_folder/*.srt)
do
	mv $i ${i%.srt}.chs.srt
done


