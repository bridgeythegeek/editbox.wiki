# Introduction
Editbox works by iterating the windows objects and looking for the `!Edit` atom class. Recently, I was doing some testing on Windows Vista SP1 32-bit and discovered that the plugin did nothing! There were no window objects with a suitable matching atom class. So I needed to roll up my sleeves.

# Transcript
[[images/20160503204754_VistaSP1x86.png]]
```
vol.py --profile VistaSP1x86 -f VistaSP1x86*.vmem windows
```
```
--SNIP--
Window Handle: #30126 at 0xfe817f98, Name: 
ClassAtom: 0xc052, Class: ConsoleProgmanHandle
SuperClassAtom: 0xc018, SuperClass: Edit
pti: 0xfe5871b8, Tid: 3228 at 0x83861ba8
ppi: 0xfe5c5e50, Process: notepad.exe, Pid: 3224
Visible: Yes
Left: 30, Top: 135, Bottom: 593, Right: 409
Style Flags: WS_VSCROLL,WS_CHILD,WS_OVERLAPPED,WS_VISIBLE,WS_HSCROLL
ExStyle Flags: WS_EX_CLIENTEDGE,WS_EX_LTRREADING,WS_EX_RIGHTSCROLLBAR,WS_EX_LEFT
Window procedure: 0x751f01c6
--SNIP--
```
What the freak is `ConsoleProgramHandle`??? But SuperClass of `Edit!` Bring on the volshell.
```
vol.py --plugins editbox/ --profile VistaSP1x86 -f VistaSP1x86*.vmem volshell
Volatility Foundation Volatility Framework 2.5
Current context: System @ 0x831528a0, pid=4, ppid=0 DTB=0x122000
Welcome to volshell! Current memory image is:
file:///slw/VMware%20VMs/VistaSP1x86/VistaSP1x86-09beecd1.vmem
To get help, type 'hh()'
```
Change context to notepad.exe
```
>>> cc(pid=3224)
Current context: notepad.exe @ 0x837b6d90, pid=3224, ppid=2528 DTB=0x3db8b460
```
Get the offset to the tagWND:
```
>>> dd(0xfe817f98, length=4)
fe817f98  fe80ddf0
>>> dt('tagWND', address=0xfe80ddf0)
[tagWND tagWND] @ 0xFE80DDF0
0x0   : head                           4269858288
0x1c  : ExStyle                        WS_EX_CLIENTEDGE,WS_EX_LTRREADING,WS_EX_RIGHTSCROLLBAR,WS_EX_LEFT
0x20  : style                          WS_VSCROLL,WS_CHILD,WS_OVERLAPPED,WS_VISIBLE,WS_HSCROLL
0x24  : hModule                        5898240
0x2c  : spwndNext                      4269858632
0x30  : spwndPrev                      0
0x34  : spwndParent                    4269899616
0x38  : spwndChild                     0
0x3c  : spwndOwner                     0
0x40  : rcWindow                       4269858352
0x50  : rcClient                       4269858368
0x60  : lpfnWndProc                    1964966342
0x64  : pcls                           4269900328
0x80  : strName                        -
0x8c  : cbwndExtra                     -25121848
0x98  : dwUserData                     590163
```
Quick check, match "Window procedure: 0x751f01c6" (from the `windows` plugin output)
```
>>> hex(1964966342)
'0x751f01c6'
```
Looks good. Let's jump to the end of the window object.
```
>>> dd(0xfe80ddf0 + addrspace().profile.get_obj_size('tagWND'))
fe80de94  00000000 00000000 00000008 002d45e8
fe80dea4  00000000 0001000d 0c000018 fe818228
--SNIP--
```
That `002d45e8` looks like a good target*. Time to import my new plugin...

(* Yeah. Erm, can't really say why that looks like a good target. It's just experience I'm afraid.)
```
>>> import volatility.plugins.editbox as editbox
```
Add my vtypes
```
>>> addrspace().profile.vtypes.update(editbox.editbox_vtypes_vista7_x86)
```
Add my classes
```
>>> addrspace().profile.object_classes.update(editbox.Editbox2.editbox_classes)
```
Compile the profile
```
>>> addrspace().profile.compile()
```
Let's try and marshal the `COMCTL_EDIT` structure.
```
>>> dt('COMCTL_EDIT', 0x002d45e8)
[COMCTL_EDIT COMCTL_EDIT] @ 0x002D45E8
0x0   : hBuf                           33554436
0xc   : nChars                         22
0x14  : selStart                       8
0x18  : selEnd                         8
0x30  : pwdChar                        0
0x38  : hWnd                           196902
0x58  : parenthWnd                     131362
0x88  : undoBuf                        2975384
0x8c  : undoPos                        8
0x90  : undoLen                        9
0xf4  : bEncKey                        0
```
Looks good! Let's make an object so we can take advantage of the class's methods.
```
>>> e = obj.Object('COMCTL_EDIT', offset=0x002d45e8, vm=proc().get_process_address_space())
>>> e
[COMCTL_EDIT COMCTL_EDIT] @ 0x002D45E8
```
Is the text parsed correctly?
```
>>> e.dump_meta(sys.stdout)
nChars            : 22
selStart          : 8
selEnd            : 8
isPwdControl      : False
undoPos           : 8
undoLen           : 9
address-of undoBuf: 0x2d6698
undoBuf           : some text
>>> e.dump_data(sys.stdout)
Cutting  from Notepad!
```
\*drops mic\*