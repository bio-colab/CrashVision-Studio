# Sample output

Generated with:

```bash
crashvision analyze hello_x64.exe --format all --out ./reports \
            --exception 0xC0000005 --module nvspcap64.dll
```

against a real MinGW-compiled x64 Windows executable. Open `sample.html` in a
browser to see the self-contained report (auto dark/light).
