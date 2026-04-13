# Mini Wine Core 🍷

A minimal Windows compatibility layer prototype written in C.

## 🚀 Features
- Parses Windows PE (.exe) files
- Detects MZ and PE headers
- Identifies 32-bit / 64-bit executables
- Extracts basic metadata
- Locates Import Directory (DLL dependencies)

## 🧠 Concept
This project simulates how Wine loads Windows executables on Linux.

It reads the PE (Portable Executable) format, identifies headers, and prepares for resolving DLL dependencies similar to how Windows loader or Wine works internally.

## 🛠️ Tech Stack
- C (Low-level programming)
- Linux
- GCC

## ▶️ Usage

```bash
gcc main.c pe_parser.c -o wincompat
./wincompat file.exe

⚠️ Challenges Faced
Understanding PE file structure (DOS Header, NT Headers)
Handling binary file parsing instead of text
Correctly locating PE header using e_lfanew
Debugging segmentation faults due to wrong offsets
Implementing RVA → file offset conversion
Handling pointer movement in file parsing
Dealing with incorrect string reading from binary data

🐞 Current Limitation
DLL names are not fully extracted yet due to issues in:
RVA to offset mapping accuracy
Reading null-terminated strings from binary files

👉 This part is under improvement.
📌 Future Improvements
Fully parse Import Table
Extract DLL names correctly
Parse imported functions (e.g., MessageBoxA)
Simulate basic Windows loader behavior

💡 Learning Outcome
Deep understanding of PE file format
Binary parsing techniques
Low-level debugging and memory handling
Basics of how Wine / Windows loader works
