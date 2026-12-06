#!/bin/bash

DIRS="./tests ./acp_demux"

isort $DIRS
black $DIRS