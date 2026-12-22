CXX = g++
CXXFLAGS = -std=c++17 -O2 -Wall
LDFLAGS = -lcryptopp

TARGET = cipher_file
SRC = cipher_file.cpp

all: $(TARGET)

$(TARGET): $(SRC)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SRC) $(LDFLAGS)

clean:
	rm -f $(TARGET) *.o
