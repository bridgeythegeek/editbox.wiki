# Introduction
Editbox works well with Windows XP and Windows 7. There's some weirdness with Vista that seems to be more fundamental to Volatility than being Editbox, and it can't really be tested with 8 or 10.

The reason it can't be tested is because Editbox relies on Volatility being able to iterate the window objects so that Editbox can pick up on the `!Edit` in the atom class name. But in my testing, I haven't seen any such atom class names in 8 or 10. Ignoring that problem for now, how can I test whether the structures I have defined for Windows 7 are the same for Windows 8 or Windows 10. If I could find the window in memory then I could marshal it into the structure and see what happens. But there's a catch-22 here: we don't know where the `Edit` control is. How can we find it?

# Taint the Memory
Tainting is the process of marking something so you can find it later. Simply, I can introduce something into the control that I can find in memory later and hopefully work backwards to the window object. You'd be forgiven for thinking that the answer is "type some text in the Edit control". This probably would work, but the text is actually pointed to by a double-referenced pointer so that's an extra step than the undo buffer. A pointer to the undo buffer is stored directly in the Edit's structure. So, the sensible thing is to put something we can find into the undo buffer.

I decided to start with Windows 10 because if the structure in Windows 10 is the same as Windows 7 it's a pretty safe bet that it's the same in Windows 8.

So, I fired up my VMware Windows 10 VM and opened up Notepad and typed some text in. I typed the term "CUT!" and cut it from the control - this puts it in the control's undo buffer.

[[images/20160507212043_Win10x64.png]]

# Process Overview
So, this is the plan:
 1. Dump the process memory with `memdump`.
 1. Locate the text in the undo buffer.
 1. Translate the offset of the text in the dump file into a virtual address.
 1. Search the dump file for the virtual address (remembering it's little-endian).
 1. Calculate the start of the window object based on the position of the undo buffer in the structure.

# Let's Go!
## 1. Dump the process memory with `memdump`.