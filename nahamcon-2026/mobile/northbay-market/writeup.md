## NorthBay Market

## Description

I wonder what you can really get out of Northbay Market. Choose wisely though, once you claim your welcome bonus coin, there's no going back xd.

## Exploitation

Starting by downloading the given mobile apk and install the `northbay.apk` on a rooted emulator just to see what we’re working with, opening the app closes within 5secs stating `Device not supported` that the device we are using is rooted, which means it know that we are running the application on a rooted device.

<img width="1126" height="919" alt="image" src="https://github.com/user-attachments/assets/c79fca9f-5fb5-4a4f-852f-841c436c50f7" />

Alright so first thing is getting past this before anything else. We should first analyze the apk to know which framework it was built on, can use either `apktool` or `jadx-gui` to get that info. With `apktool`, decompile it and go under the `assets` directory, and with `jadx-gui`, just check under source code, either one should reveal it.

```
└─$ apktool d northbay.apk
Picked up JAVA_TOOL_OPTIONS: -Djava.net.preferIPv4Stack=true
I: Using Apktool 2.7.0-dirty on northbay.apk
I: Loading resource table...
I: Decoding AndroidManifest.xml with resources...
I: Loading resource table from file: /home/abzeesec/.local/share/apktool/framework/1.apk
I: Regular manifest package...
I: Decoding file-resources...
I: Decoding values */* XMLs...
I: Baksmaling classes.dex...
I: Copying assets and libs...
I: Copying unknown files...
I: Copying original files...
I: Copying META-INF/services directory
--------------------------------------------------------------------
└─$ ls northbay/assets
dexopt  flutter_assets
```
<img width="1323" height="635" alt="image" src="https://github.com/user-attachments/assets/5d208e2d-27c6-4634-9316-d098c63ebcc2" />

Yep, Flutter, confirmed by the assets folder showing `flutter_assets` and also `jadx-gui` showing `io.flutter`. That matters a lot, it means whatever UI logic and anything interesting isn’t going to be sitting around as readable Java, most of it is compiled straight into `libapp.so`, we’ll come back to that.

Now back to using jadx-gui since Flutter code are compiled using Dart it won’t be easy by just searching the text on the app ui, instead we will use `jadx-gui` and explore the package name which are always in source code, under `com` showing the package name we can click on that which should show a name `DeviceGuard` and `MainActivity`, the `DeviceGuard` based on the name should already give a hint that’s definitely where the root detection lives.

<img width="1001" height="609" alt="image" src="https://github.com/user-attachments/assets/92a8c4f3-25b1-4cd5-b533-0567ccc3d08c" />

We can view it content and see what it doing.

<img width="1324" height="620" alt="image" src="https://github.com/user-attachments/assets/38c417eb-2ab5-4088-9111-3ef68129d872" />
<img width="1327" height="607" alt="image" src="https://github.com/user-attachments/assets/ff944dcf-f174-489e-ad40-e4bad2c73976" />

So basically it opened up `scan()` and does a chain of checks like root apps installed, su binary present, test-keys build, debuggable flag, a signature check, all returning short string codes depending on what it finds, and `ok` if everything’s clean. So the whole gate is just whatever `scan()` returns, This is where Frida comes in, we can just literally hook it and force it to always return `ok`, skipping every check at once using this simple frida script.

```
Java.perform(function () {
  var Guard = Java.use('com.northbay.northbay_market.DeviceGuard');
  Guard.scan.implementation = function () {
    console.log('[+] DeviceGuard.scan() hooked, returning ok');
    return 'ok';
  };
  console.log('[+] Hook installed');
});
```

Ran it with `frida -U -f com.northbay.northbay_market -l hook.js` and the app actually opens this time straight into the marketplace.

<img width="1042" height="369" alt="image" src="https://github.com/user-attachments/assets/1b34023e-61a9-42c2-bf5c-22a80e2d001f" />
<img width="1372" height="771" alt="image" src="https://github.com/user-attachments/assets/d5550f66-bf55-4ca7-85c9-48be8cee6c7d" />

Now we are looking at a proper store, a bunch of normal items, a 0 coin balance, a claim button that gives only 2 coins once and after claiming no option to claim again, only if we clear the app data can we claim again for 2 coins, and a flag item sitting at 1337 coins which can't be afford with the current balance. There’s also a cheaper 1 coin `flag` item which is a fake flag.

So the actual target is getting way more than 2 coins out of that claim button, basically a client-side trust issue, although static analysis could also be used to solve this, I’m going with the dynamic way instead. Since the app is `Flutter/Dart` and not Java, jadx isn’t going to show anything useful here, this is where Blutter by worawit comes in, it’s basically the equivalent of a decompiler but for compiled Dart AOT snapshots. targetting `libapp.so` to pull out readable function names, `offsets`, and the object pool, basically the Dart equivalent of what jadx just gave us for the Java side.


```
python3 blutter.py lib/arm64-v8a out
```

Well just like the command above, point it to the `lib/arm` directory of northbay which will print out the function names, `offsets`, and object pool, we can go through it and find the wallet offset address to hook. Reason for wallet is because anything balance related in an app like this is usually called wallet, so that’s the proper side to check.

```
└─$ python3 blutter.py lib/arm64-v8a out
Dart version: 3.5.4, Snapshot: 80a49c7111088100a233b2ae788e1f48, Target: android arm64
flags: product no-code_comments no-dwarf_stack_traces_mode dedup_instructions no-tsan no-msan arm64 android compressed-pointers
libapp is loaded at 0x7bbd02400000
Dart heap at 0x7bbc00000000
Analyzing the application
Dumping Object Pool
Generating application assemblies
Generating Frida script
```

We will now analyze the content of the wallet to get its address, which should be in the asm/northbay_market directory of the output folder, under there should be several decompiled dart files from the app’s own build.

Reviewing the content of `wallet.dart` from the output folder we can see functions like `_read`, `_save`, `_sign`, `claim`, `purchase`, `_receipt`, a bunch of stuff handling the wallet file itself, but the one that matters is claim, that’s the function that actually runs when we press the claim button. Looking at its disassembly, it calls `_loadBonusConfig()` first, then passes whatever that returns straight into `claimBonus()`. Also we can see that the `claimBonus()` function address is `0x2e8e9c`.

<img width="1739" height="955" alt="image" src="https://github.com/user-attachments/assets/5b5bd1b2-5216-4ba8-af0b-6fb8995c0996" />

So claimBonus is the one actually deciding how many coins we get. A small function that just trims a string and parses it as an int. 

<img width="1155" height="642" alt="image" src="https://github.com/user-attachments/assets/89b1205e-3111-4a8e-8876-62f6baa43d3f" />

Fully understanding how it works we can then write our Frida script, hooking into libapp and making sure we set our address to the claim function, telling it that instead of claiming 2 coins it will get replaced with the amount, any amount we want it to claim instead, using this Frida hook payload.

```
console.log('[claim] script loaded, arch=' + Process.arch);

var base = Module.findBaseAddress('libapp.so');
var target = base.add(0x2e8e9c);

Interceptor.attach(target, {
  onLeave: function (retval) {
    retval.replace(ptr(10000));
    console.log('[+] claimBonus hooked!');
  }
});
```

With this frida hook script so instead of whatever it actually parses, the return value just gets overwritten to 10000 every time it’s called. Before hooking it we have to make sure our first script of root detection bypass script is running, then get the PID of the app and a new terminal to run the second script.

<img width="1902" height="663" alt="image" src="https://github.com/user-attachments/assets/97e39a5b-24fd-4094-9b73-7d087b61c480" />

Now we have enough money to buy the flag.

<img width="1668" height="599" alt="image" src="https://github.com/user-attachments/assets/9ff64754-be4b-455e-b11e-50b619ed9478" />
<img width="1708" height="593" alt="image" src="https://github.com/user-attachments/assets/4d96c9b2-91be-446d-b171-44a6c3c7c2db" />

Another way to solve this, without going dynamic at all, is just statically reading through the Dart files Blutter gave, one after the other. The wallet logic isn’t all in one place, it’s split across `wallet.dart`, `vault.dart`, and `mask.dart`. Going through each by hand, pulling the masked key arrays, the HMAC construction, and the AES decryption, we could reimplement the whole thing in Python and decrypt the flag offline.
