# Makefile to build sample

GOFILES=$(shell find . -name '*.go'  -print|sed -e 's/.\///g' )

.default: 	all

all:		build 

build:		$(GOFILES)
			go build

test:		$(GOFILES)
			go test

install:	$(GOFILES)
			go install


