// Runs in the Windows VM for far.py: starts programs there, at a pseudo console or with pipes, and carries bytes between them and the test on
// the other side. One connection for each program. Listens on the VM's loopback only, and ends with the connection that started it.
using System; using System.Collections.Concurrent; using System.Collections.Generic; using System.ComponentModel; using System.IO; using System.IO.Pipes; using System.Linq; using System.Net; using System.Net.Sockets;
using System.Runtime.InteropServices; using System.Security.AccessControl; using System.Security.Principal; using System.Text; using System.Text.Json; using System.Threading; using Microsoft.Win32.SafeHandles;

public static class Far {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct Startup {
        public int cb; public string a, desktop, title; public int x, y, w, h, cw, ch, fill, flags; public short show, b2; public IntPtr r2, i, o, e, attributes; }
    [StructLayout(LayoutKind.Sequential)] struct Info { public IntPtr process, thread; public int pid, tid; }
    [DllImport("kernel32", SetLastError = true)] static extern bool CreatePipe(out IntPtr r, out IntPtr w, IntPtr sa, int size);
    [DllImport("kernel32", SetLastError = true)] static extern bool SetHandleInformation(IntPtr h, int mask, int flags);
    [DllImport("kernel32")] static extern int CreatePseudoConsole(int size, IntPtr i, IntPtr o, int flags, out IntPtr pc);
    [DllImport("kernel32")] static extern int ResizePseudoConsole(IntPtr pc, int size);
    [DllImport("kernel32")] static extern void ClosePseudoConsole(IntPtr pc);
    [DllImport("kernel32", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(IntPtr l, int n, int f, ref IntPtr size);
    [DllImport("kernel32", SetLastError = true)] static extern bool UpdateProcThreadAttribute(IntPtr l, int f, IntPtr what, IntPtr v, IntPtr n, IntPtr a, IntPtr b);
    [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessW(string app, StringBuilder line, IntPtr a, IntPtr b, bool inherit, int flags, IntPtr env, string cwd, ref Startup s, out Info i);
    [DllImport("kernel32")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32")] static extern int WaitForSingleObject(IntPtr h, int ms);
    [DllImport("kernel32")] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("kernel32")] static extern bool TerminateProcess(IntPtr h, uint code);
    [DllImport("kernel32")] static extern bool FreeConsole();
    [DllImport("kernel32")] static extern bool AttachConsole(int pid);
    [DllImport("kernel32")] static extern bool SetConsoleCtrlHandler(IntPtr f, bool add);
    delegate bool Handler(int what);
    [DllImport("kernel32")] static extern bool SetConsoleCtrlHandler(Handler f, bool add);
    static readonly Handler stay = _ => true;
    [DllImport("kernel32")] static extern bool GenerateConsoleCtrlEvent(int what, int group);

    [DllImport("kernel32", CharSet = CharSet.Unicode)] static extern IntPtr CreateFileW(string name, uint access, int share, IntPtr a, int how, int flags, IntPtr b);
    [DllImport("kernel32")] static extern bool GetConsoleMode(IntPtr h, out int mode);
    static int Mode(string name) { var h = CreateFileW(name, 0xC0000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero); GetConsoleMode(h, out int m); CloseHandle(h); return m; }

    [StructLayout(LayoutKind.Sequential)] struct Region { public IntPtr at, whole; public int first; public short part; public long size; public int state, protect, type; }
    [DllImport("kernel32")] static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr at, out Region r, IntPtr n);
    [DllImport("kernel32")] static extern bool ReadProcessMemory(IntPtr h, IntPtr at, byte[] b, IntPtr n, out IntPtr got);
    // Which of these pieces are anywhere in the memory of a program: lines of `label hex`, each byte inverted, as for memtest/look.c.
    static byte[] Search(IntPtr process, string pieces) {
        var all = pieces.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.Split(' ')).Select(l => (label: l[0], piece: Convert.FromHexString(l[1]).Select(x => (byte)~x).ToArray())).ToList();
        var found = new SortedSet<string>(); var b = new byte[1 << 20]; const int over = 64;
        for (long at = 0; VirtualQueryEx(process, (IntPtr)at, out var r, (IntPtr)Marshal.SizeOf<Region>()) != 0; at = (long)r.at + r.size) {
            if (r.state != 0x1000 || (r.protect & 0x101) != 0) continue; // Not there, or nobody may read it.
            for (long i = 0; i < r.size; i += b.Length - over)
                if (ReadProcessMemory(process, (IntPtr)((long)r.at + i), b, (IntPtr)Math.Min(b.Length, r.size - i), out var got))
                    foreach (var (label, piece) in all) if (b.AsSpan(0, (int)got).IndexOf(piece) >= 0) found.Add(label);
        }
        return Encoding.ASCII.GetBytes(string.Concat(found.Select(l => l + "\n")) + "done\n");
    }

    static readonly object consoles = new object();
    static readonly ConcurrentDictionary<int, bool> ways = new();
    static readonly ConcurrentDictionary<string, object> homes = new();

    public static void Serve(int port) {
        AppDomain.CurrentDomain.UnhandledException += (_, e) => { Console.WriteLine(e.ExceptionObject); Console.Out.Flush(); };
        var l = new TcpListener(IPAddress.Loopback, port); l.Start(200);
        Console.WriteLine("ready"); Console.Out.Flush();
        new Thread(() => { while (true) { var c = l.AcceptTcpClient(); c.NoDelay = true; new Thread(() => { try { One(c); } catch (Exception e) { Console.Error.WriteLine(e.Message); } finally { c.Close(); } }) { IsBackground = true }.Start(); } }) { IsBackground = true }.Start();
        while (Console.In.Read() >= 0) { }
        Environment.Exit(0);
    }
    // A pipe there for a socket here. Its owner is this user, or the Administrators.
    static void Agent(string name, int port) {
        NamedPipeServerStream Make() => new NamedPipeServerStream(name, PipeDirection.InOut, -1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var next = Make();
        new Thread(() => { while (true) {
            next.WaitForConnection(); var p = next; next = Make();
            new Thread(() => { try {
                using var d = new TcpClient(); d.Connect("10.0.2.2", port); var s = d.GetStream();
                var t = p.CopyToAsync(s).ContinueWith(_ => d.Client.Shutdown(SocketShutdown.Send)); s.CopyTo(p);
            } catch (Exception) { } finally { p.Dispose(); } }) { IsBackground = true }.Start();
        } }) { IsBackground = true }.Start();
    }
    static byte[] Take(Stream s, int n) { var b = new byte[n]; s.ReadExactly(b, 0, n); return b; }
    static void Give(Stream s, char type, byte[] b, int n) { lock (s) { var h = new byte[5]; h[0] = (byte)type; BitConverter.GetBytes(n).CopyTo(h, 1); s.Write(h, 0, 5); s.Write(b, 0, n); } }

    static void One(TcpClient c) {
        var s = c.GetStream();
        var ask = JsonDocument.Parse(Take(s, BitConverter.ToInt32(Take(s, 4)))).RootElement;
        if (ask.TryGetProperty("dial", out var to)) { using var d = new TcpClient(); d.Connect(IPAddress.Loopback, to.GetInt32()); s.WriteByte(1); Both(c, d); return; }
        if (ask.TryGetProperty("listens", out var at)) { if (System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(e => e.Port == at.GetInt32())) s.WriteByte(1); return; }
        foreach (var p in ask.GetProperty("ports").EnumerateArray()) Way(p.GetInt32());
        Run(s, ask);
    }
    // The servers are on the computer outside, which is 10.0.2.2 from here. A connection to the loopback goes there.
    static void Way(int port) {
        if (!ways.TryAdd(port, true)) return;
        var l = new TcpListener(IPAddress.Loopback, port);
        try { l.Start(200); } catch (SocketException) { ways.TryRemove(port, out _); return; }
        new Thread(() => { while (true) { var c = l.AcceptTcpClient(); new Thread(() => { try { using var d = new TcpClient(); d.Connect("10.0.2.2", port); Both(c, d); } catch (Exception) { } finally { c.Close(); } }) { IsBackground = true }.Start(); } }) { IsBackground = true }.Start();
    }
    static void Both(TcpClient a, TcpClient b) {
        a.NoDelay = b.NoDelay = true;
        var t = new Thread(() => Carry(a, b)) { IsBackground = true }; t.Start(); Carry(b, a); t.Join();
    }
    static void Carry(TcpClient a, TcpClient b) {
        var buf = new byte[65536];
        try { int n; while ((n = a.Client.Receive(buf)) > 0) b.Client.Send(buf, n, SocketFlags.None); b.Client.Shutdown(SocketShutdown.Send); }
        catch (Exception) { try { b.Client.Close(0); } catch (Exception) { } try { a.Client.Close(0); } catch (Exception) { } }
    }

    // What is not in `files` goes, and what is the same stays as it is: another program may be using it.
    static void Put(string home, JsonElement files) {
        var kept = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in files.EnumerateArray()) {
            var path = Path.GetFullPath(f.GetProperty("path").GetString()); var data = f.GetProperty("data").GetBytesFromBase64(); int mode = f.GetProperty("mode").GetInt32();
            kept.Add(path); Directory.CreateDirectory(Path.GetDirectoryName(path));
            lock (homes) { // Several programs may bring the same file at once.
            if (File.Exists(path) && File.ReadAllBytes(path).AsSpan().SequenceEqual(data)) continue;
            File.WriteAllBytes(path, data); }
            if ((mode & 63) != 0) {
                var i = new FileInfo(path); var a = i.GetAccessControl();
                a.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), (mode & 18) != 0 ? FileSystemRights.Modify : FileSystemRights.Read, AccessControlType.Allow)); i.SetAccessControl(a);
            }
        }
        Directory.CreateDirectory(home);
        foreach (var f in Directory.EnumerateFiles(home, "*", SearchOption.AllDirectories)) if (!kept.Contains(Path.GetFullPath(f))) try { File.Delete(f); } catch (IOException) { }
    }
    static byte[] Back(string home) {
        var all = new List<object>();
        foreach (var f in Directory.EnumerateFiles(home, "*", SearchOption.AllDirectories)) try {
            using var s = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); var b = new byte[s.Length]; s.ReadExactly(b);
            all.Add(new { path = f.Replace('\\', '/'), data = Convert.ToBase64String(b) });
        } catch (IOException) { }
        return JsonSerializer.SerializeToUtf8Bytes(all);
    }

    // How a program written in C takes its command line apart.
    static string Quote(string a) {
        if (a.Length > 0 && a.IndexOfAny(" \t\n\v\"".ToCharArray()) < 0) return a;
        var r = new StringBuilder("\""); int back = 0;
        foreach (var ch in a) { if (ch == '\\') { back++; continue; } r.Append('\\', ch == '"' ? back * 2 + 1 : back).Append(ch); back = 0; }
        return r.Append('\\', back * 2).Append('"').ToString();
    }
    static IntPtr Mine(IntPtr h) { SetHandleInformation(h, 1, 0); return h; }

    static void Run(NetworkStream s, JsonElement ask) {
        string home = ask.GetProperty("home").GetString();
        var gate = homes.GetOrAdd(home, _ => new object());
        lock (gate) Put(home, ask.GetProperty("files"));
        if (ask.TryGetProperty("agent", out var agent)) Agent(agent.GetProperty("pipe").GetString(), agent.GetProperty("port").GetInt32());
        bool tty = ask.GetProperty("tty").GetBoolean();
        var env = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (System.Collections.DictionaryEntry e in Environment.GetEnvironmentVariables()) env[(string)e.Key] = (string)e.Value;
        foreach (var e in ask.GetProperty("env").EnumerateObject()) env[e.Name] = e.Value.GetString();
        var block = Marshal.StringToHGlobalUni(string.Concat(env.Select(e => $"{e.Key}={e.Value}\0")) + "\0");
        string line = ask.TryGetProperty("line", out var l) ? l.GetString() : string.Join(" ", ask.GetProperty("args").EnumerateArray().Select(a => Quote(a.GetString())));

        IntPtr inR, inW, outR, outW, errR = IntPtr.Zero, errW = IntPtr.Zero, pc = IntPtr.Zero, size = IntPtr.Zero, held = IntPtr.Zero;
        CreatePipe(out inR, out inW, IntPtr.Zero, 65536); CreatePipe(out outR, out outW, IntPtr.Zero, 65536);
        var start = new Startup { cb = Marshal.SizeOf<Startup>() };
        InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
        start.attributes = Marshal.AllocHGlobal(size); InitializeProcThreadAttributeList(start.attributes, 1, 0, ref size);
        start.flags = 0x100;
        if (tty) {
            int hr = CreatePseudoConsole(ask.GetProperty("rows").GetInt32() << 16 | ask.GetProperty("cols").GetInt32(), inR, outW, 0, out pc); if (hr != 0) throw new Win32Exception(hr);
            CloseHandle(inR); CloseHandle(outW);
            UpdateProcThreadAttribute(start.attributes, 0, (IntPtr)0x20016, pc, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero);
        } else {
            CreatePipe(out errR, out errW, IntPtr.Zero, 65536);
            start.i = inR; start.o = outW; start.e = errW;
            held = Marshal.AllocHGlobal(3 * IntPtr.Size); Marshal.Copy(new[] { inR, outW, errW }, 0, held, 3);
            foreach (var h in new[] { inR, outW, errW }) SetHandleInformation(h, 1, 1);
            UpdateProcThreadAttribute(start.attributes, 0, (IntPtr)0x20002, held, (IntPtr)(3 * IntPtr.Size), IntPtr.Zero, IntPtr.Zero);
        }
        Info p;
        var cwd = ask.TryGetProperty("cwd", out var w) ? w.GetString() : home;
        lock (consoles) { SetConsoleCtrlHandler(IntPtr.Zero, false); // A program inherits that Ctrl-C means nothing to its parent.
        if (!CreateProcessW(null, new StringBuilder(line), IntPtr.Zero, IntPtr.Zero, !tty, 0x80400 | (tty ? 0 : 0x08000000), block, cwd, ref start, out p)) throw new Win32Exception(Marshal.GetLastWin32Error(), "cannot start " + line); }
        CloseHandle(p.thread); Marshal.FreeHGlobal(block);
        if (!tty) { CloseHandle(inR); CloseHandle(outW); CloseHandle(errW); }
        Thread Pump(IntPtr from, char type) {
            var t = new Thread(() => { using var f = new FileStream(new SafeFileHandle(from, true), FileAccess.Read, 1); var b = new byte[65536]; try { int n; while ((n = f.Read(b, 0, b.Length)) > 0) Give(s, type, b, n); } catch (Exception) { } }) { IsBackground = true };
            t.Start(); return t;
        }
        var pumps = new List<Thread> { Pump(outR, 'o') }; if (!tty) pumps.Add(Pump(errR, 'e'));
        long stopped = 0; bool closed = false; var shut = new object();
        void Close() { lock (shut) { if (!closed && tty) ClosePseudoConsole(pc); closed = true; } }
        var control = new Thread(() => {
            using var f = new FileStream(new SafeFileHandle(inW, true), FileAccess.Write, 1);
            var todo = new BlockingCollection<byte[]>(64);
            new Thread(() => { try { foreach (var b in todo.GetConsumingEnumerable()) { if (b.Length == 0) { f.Close(); break; } f.Write(b); f.Flush(); } } catch (Exception) { while (todo.TryTake(out _, 1000)) { } } }) { IsBackground = true }.Start();
            try { while (true) {
                var h = Take(s, 5); var b = Take(s, BitConverter.ToInt32(h, 1));
                switch ((char)h[0]) {
                    case 'i': todo.TryAdd(b, 60000); break;
                    case 'q': if (!tty) todo.TryAdd(new byte[0], 60000); break;
                    case 'r': lock (shut) if (!closed) ResizePseudoConsole(pc, BitConverter.ToInt32(b)); break;
                    case 'k': TerminateProcess(p.process, 137); break;
                    case 'c': case 'b': stopped = Environment.TickCount64; lock (consoles) { FreeConsole(); if (AttachConsole(p.pid)) { SetConsoleCtrlHandler(stay, true); GenerateConsoleCtrlEvent(h[0] == 'c' ? 0 : 1, 0); Thread.Sleep(100); SetConsoleCtrlHandler(stay, false); FreeConsole(); } } break;
                    case 'm': string m; lock (consoles) { FreeConsole(); AttachConsole(p.pid); m = $"{Mode("CONIN$"):x} {Mode("CONOUT$"):x}"; FreeConsole(); } Give(s, 'm', Encoding.ASCII.GetBytes(m), m.Length); break;
                    case 's': var labels = Search(p.process, Encoding.ASCII.GetString(b)); Give(s, 's', labels, labels.Length); break;
                    case 'x': stopped = Environment.TickCount64; new Thread(Close) { IsBackground = true }.Start(); break;
                }
            } } catch (Exception) { if (WaitForSingleObject(p.process, 0) != 0) TerminateProcess(p.process, 137); todo.CompleteAdding(); }
        }) { IsBackground = true };
        control.Start();
        WaitForSingleObject(p.process, -1);
        GetExitCodeProcess(p.process, out uint code); long took = stopped == 0 ? 0 : Environment.TickCount64 - stopped;
        if (tty) Close();
        foreach (var t in pumps) t.Join(20000);
        byte[] files; lock (gate) files = Back(home);
        Give(s, 'f', files, files.Length);
        Give(s, 'x', BitConverter.GetBytes(code | took << 32), 8);
        control.Join(20000); // The other side has read that, and closed the connection.
        CloseHandle(p.process);
    }
}
