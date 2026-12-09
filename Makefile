CC       = cc
CFLAGS   = -std=c23 -Wall -Wextra -Werror -g -O0
SANITIZE = -fsanitize=address,undefined -fno-omit-frame-pointer

# make DEBUG=1 traces parsing on stderr
ifdef DEBUG
CFLAGS += -DDEBUG
endif

.PHONY: all test sanitize clean leak-linux leak-mac

all: parser

parser: main.o parser.o
	$(CC) $(CFLAGS) -o $@ $^

tests: tests.o parser.o
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c parser.h
	$(CC) $(CFLAGS) -c -o $@ $<

main.o tests.o: sample_packet.h

test: tests
	./tests

# Build the tests with address and undefined-behaviour sanitizers and run them.
sanitize: tests.c parser.c parser.h sample_packet.h
	$(CC) $(CFLAGS) $(SANITIZE) -o tests-sanitize tests.c parser.c
	./tests-sanitize

clean:
	rm -rf *.o *.dSYM parser tests tests-sanitize valgrind-out.txt

leak-linux: parser tests
	rm -f valgrind-out.txt
	valgrind --leak-check=full \
			 --show-leak-kinds=all \
			 --track-origins=yes \
			 --verbose \
			 --log-file=valgrind-out.txt \
			 ./parser
	valgrind --leak-check=full --error-exitcode=1 ./tests

leak-mac: parser tests
	leaks --atExit -- ./parser
	leaks --atExit -- ./tests
