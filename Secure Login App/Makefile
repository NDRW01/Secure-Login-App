CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -O2
LIBS = -lsqlite3 -largon2 -lpthread
SRCS = main.cpp
TARGET = login_app

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SRCS) $(LIBS)

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)

