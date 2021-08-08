# Makefile to build sample
# PC compils should use go build
GOFILES=$(shell find . -name '*.go'  -print|sed -e 's/.\///g' )

.default: 	all

all:		build 

build:		$(GOFILES)
			go build

test:		$(GOFILES)
			go test

install:	$(GOFILES)
			go install


