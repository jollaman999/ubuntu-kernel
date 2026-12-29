# jollaman999 ubuntu-kernel

[한국어 문서](docs/README.ko.md)

The Ubuntu 26.10 (stonking) kernel with **arp_project** on top.

| | |
|---|---|
| Base | Ubuntu `Ubuntu-unstable-7.4.0-3.3` (linux-unstable tag on upstream `v7.4-rc7`), with upstream `v7.4` merged in |
| Ubuntu patches | everything in `linux-unstable 7.4.0-3.3`, plus the SAUCE patches from stonking `master-next` (`Ubuntu-7.3.0-28.28`) that 7.4 was missing (see `debian.master/changelog` for 7.4.0-7.7, 7.4.0-8.8, 7.4.0-9.9, 7.4.0-13.13 and 7.4.0-14.14) |
| upstream stable | none yet; `v7.4.1` is not released |
| Package version | `7.4.0-14.14`, so `uname -r` says `7.4.0-14-generic` |
| Older lines | the 7.3.x work is kept on the `linux-7.3` branch, ending at `7.3.0-27.27`, and the 7.2.x work on the `linux-7.2` branch, ending at `7.2.3-11.11` |
| Added | arp_project 4.4 |

## arp_project

It keeps the gateways the routes go through from being moved to somebody
else's hardware address: the default route's, and every other route's too,
following the routing table. Each gateway address is pinned down and any
attempt to move it is refused. A claim that answers this host's own question
for the gateway is then checked with unicast ARP probes, which tell a live
attack apart from a gateway that is really gone. Even a proven replacement
is taken only with `allow_gw_hwaddr_change` set, and that is `0` by default,
so after a real router swap write `1` to `clear_gw_hwaddr` to learn the new
one. An ICMP redirect that would move traffic off a protected gateway to a
host that is not one is ignored as well (`ignore_gw_redirect`).

The knobs live in `/sys/kernel/arp_project/`. `cat how_to_use` prints the
manual; `how_to_use_ko` is the Korean one. The lists there cover every
network namespace, and a setting written there goes to every namespace, so
both take root with `CAP_NET_ADMIN` over the host. Inside a namespace or a
container, `/proc/net/arp_project/` shows that namespace's own protected
gateways, further ports and blocked addresses.
`sysctl net.ipv4.arp_project.*` changes, or clears, one namespace only, and
writing it takes `CAP_NET_ADMIN` over that namespace.

A gateway that does not answer from a single hardware address (an HA pair, a
bonded link) is handled by `allow_multi_gw_hwaddr`. At the default `1`, a
second address that answers a unicast probe sent to it is accepted as another
port of the same gateway; at `0`, that second answer is treated as an attack
and blocked. Only a reply to a request this host sent is heard, and a second
port that replies unasked is dropped again.

Neither setting is safe against everything. At `1`, a live attacker that
answers this host's broadcast for the gateway in time and then answers its
probes gets in as a further port too, and from then on whichever port answers
a broadcast first gets the ARP table. At `0`, the real second port of an HA
pair is blocked along with it, and a gateway that fails over to that port is
cut off. Keep `1` where the gateway may answer from more than one address, and
set `0` where it is known to answer from one.

### How it works

1. **Find the gateways.** Whenever a route is added or removed,
   arp_project reads the routing table and keeps a record for every IPv4
   gateway a route goes through, on each device. That covers the default
   route, every other route, and a backup route that is not in use yet.
   Nothing that arrives on the wire can add a record. While routes keep
   changing, a new gateway can go unprotected for up to a second. In a
   network namespace other than the host's, such as a container's, with a
   large routing table that is up to 10 seconds, for every 256 new gateways.
2. **Learn each gateway's address.** The first time a gateway is resolved,
   its hardware address becomes the protected address. It comes from the
   reply to this host's own request for the gateway, or from a permanent
   entry the administrator put in the ARP table. Any other entry the
   table held for the gateway is failed when its record is made, since a
   single forged frame can have put it there before, and the gateway is
   asked again. Only an entry a control plane marked `extern_valid` is
   never failed; this host asks the whole link a few times instead, and the
   entry stays until the gateway answers. If such an entry later holds a
   blocked address, this host keeps asking, about every eight seconds.
   Once the record is there, no frame claiming the gateway reaches the ARP
   table until the address is learnt. From then on it is pinned.
3. **Check every ARP packet from a gateway's IP address** before it can
   change the ARP table. The protected address passes. A blocked address is
   refused, and so is any other address claiming the gateway; the ARP
   table keeps the protected address. A refused packet is still answered,
   only the table is held back. Only one kind of claim is looked at
   further: a reply to the broadcast request this host sent for the
   gateway, addressed to this host, arriving within 300 ms.
4. **Verify that claim.** Three times, a second apart, this host sends a
   unicast ARP request for the gateway to the protected address and
   another to the claimant. A unicast frame reaches only the host it is
   addressed to, so nobody else can answer in its place. The rounds run on
   a timer, so the verdict comes about three seconds later even if the
   claimant goes quiet. Until then the claimant is refused and the ARP
   table does not change.
5. **Act on who answered.**

   | Who answered | What it means | What happens |
   |---|---|---|
   | both | one gateway with two ports, or an attacker beside a live gateway | accepted as another port with `allow_multi_gw_hwaddr` `1` (default), blocked with `0`. Refused, not blocked, when the gateway already has 8 further ports |
   | only the claimant | the protected address is gone | the new address is taken only with `allow_gw_hwaddr_change` `1`, or on the first verdict after the gateway's route came back, as when the host moved to another network. Otherwise it is refused and logged. Never taken when another station also answered the broadcast during the verification: the old address stays protected, and while both keep answering only `clear_gw_hwaddr` learns the gateway again |
   | not the claimant | the packet named somebody else | nobody is blocked |

   A claimant that did not answer, whose replacement was refused, or for
   which no port was left, is not verified again for 60 seconds. It stays
   refused during that time, unless every route through the gateway goes
   away and one comes back.
6. **Undo it by hand when needed.** Up to 16 blocked addresses are kept for
   each network namespace, and the oldest one makes way for a new one. A block
   lasts until it is cleared, or for `attacker_timeout` seconds if that is
   set. `clear_attacker_hwaddr` unblocks every address.
   `clear_gw_hwaddr` forgets the protected addresses so they are learnt
   again. Use it after a real router swap, or when the host booted while an
   attack was already running.

```mermaid
%%{init: {"flowchart": {"htmlLabels": false}}}%%
flowchart TD
    P["ARP packet from a gateway's IP"] --> B{"Sender blocked, and not protected?"}
    B -- yes --> DROP["Keep it off the table"]
    B -- no --> L{"Gateway address learnt yet?"}
    L -- no --> FIRST["Protect the sender if this is the reply to this host's request, otherwise keep it off the table"]
    L -- yes --> S{"Sender is the protected address?"}
    S -- yes --> PASS["Pass it on"]
    S -- no --> A{"Accepted as another port?"}
    A -- "reply this host asked for" --> PASS
    A -- "reply nobody asked for" --> EVICT["Drop that port, keep the table"]
    A -- request --> KEEP["Answer it, keep the table"]
    A -- no --> Q{"Reply to this host's broadcast, within 300 ms?"}
    Q -- no --> REFUSE["Refuse, keep the table"]
    Q -- yes --> V["Probe both, 3 rounds, 1 s apart"]
    V --> J{"Who answered?"}
    J -- both --> M["Another port, or block; refused if 8 ports are taken"]
    J -- "only the claimant" --> C["Replacement, taken only if allowed"]
    J -- "not the claimant" --> N["Nobody is blocked"]
```

Full documentation:

- `Documentation/networking/arp_project.rst`
- `Documentation/translations/ko_KR/networking/arp_project.rst`

## How this differs from the stock Ubuntu kernel

### zfs is built here

Ubuntu makes `linux-modules` `Depends` on `linux-main-modules-zfs-<version>`.
Ubuntu builds that package from a separate source package against its own
ABI, so its build never matches a kernel built here. This tree builds the
package itself instead, and the dependency stays as Ubuntu has it.

Ubuntu makes this a `Depends` rather than a `Recommends` for a reason. The
installer offers root-on-ZFS, and such a system will not boot at all if the
kernel has no `zfs.ko`.

- The source is `zfs-dkms_2.4.4-1ubuntu5_all.deb`, downloaded during the
  build from Launchpad or, failing that, from the apt sources on the build
  host. The version is set by `dkms_zfs_debpath` in
  `debian/rules.d/0-common-vars.mk`; change it there to move zfs forward.
- zfs 2.4.4 does not build against Linux 7.4 as released. The patches in
  `debian/dkms-patches/zfs/` are applied to its source before the build, and
  its `configure` is generated again because they change `config/*.m4`.
  Four come from the open OpenZFS pull request
  [#19507](https://github.com/openzfs/zfs/pull/19507) "Linux 7.4 compat".
  The fifth makes zfs follow the `const struct mnt_idmap` that 7.4 passes to
  inode and xattr callbacks; the pull request does this against code that
  2.4.4 does not have yet. Drop the patches once a zfs-dkms that supports 7.4
  is out.
- The modules go to `/usr/lib/modules/7.4.0-14-generic/kernel/zfs/zfs/` in
  `linux-main-modules-zfs-7.4.0-14-generic`.
- If zfs fails to build, the whole kernel build stops. To build without zfs,
  pass both of these, so that `linux-modules` does not depend on a package
  that was never built:

  ```sh
  env do_zfs=false do_linux_main_modules_depends=false ... fakeroot debian/rules binary-generic
  ```

### v4l2loopback is built here too

Since Ubuntu `7.3.0-8.8`, `linux-modules` on amd64 also `Depends` on
`linux-main-modules-v4l2loopback-<version>`, so that v4l2loopback is in the
default installation. It is built here the same way as zfs.

- The source is `v4l2loopback-dkms_0.15.3-1ubuntu2_all.deb`, set by
  `dkms_v4l2loopback_debpath` in `debian/rules.d/0-common-vars.mk`.
- The module goes to
  `/usr/lib/modules/7.4.0-14-generic/kernel/v4l2loopback/v4l2loopback/` in
  `linux-main-modules-v4l2loopback-7.4.0-14-generic`. Only amd64 builds it.
- `do_linux_main_modules_depends=false` drops this dependency together with
  the zfs one. To build without it, pass `do_v4l2loopback=false` as well.

### ccache is used automatically

If `ccache` is installed, it wraps `CC`. Turn it off with `USE_CCACHE=0`, or
point at another binary with `CCACHE=<path>`. With no ccache installed,
nothing changes.

`HOSTCC` is not wrapped, because it is passed to rustc as
`-Clinker=$(HOSTCC)` and rustc takes only the first word as the linker.

## Building

Building anywhere other than Ubuntu 26.10 is easier in a container. You need
gcc 15, rustc 1.97, clang 22 and pahole 1.29 or newer. `docker/Dockerfile`
makes an Ubuntu 26.10 image with all of these. Run it from the top of the
tree. The directory above the tree is mounted too, because the packages are
written there. The ccache mount is optional. Inside the container ccache
reads its settings from `/ccache/ccache.conf`, so its size limit is the
default 5 GB until you run `ccache -M 20G` in the container once. The limit
is kept in that file and applies to later runs.

```sh
docker build -t arp-kdeb docker
docker run --rm -it -u "$(id -u):$(id -g)" -e HOME=/tmp \
    -e CCACHE_DIR=/ccache -v "$HOME/.cache/ccache:/ccache" \
    -v "$PWD/..:/build" -w "/build/$(basename "$PWD")" arp-kdeb
```

Inside it, or on Ubuntu 26.10 itself:

```sh
fakeroot debian/rules clean
env rustc=/usr/bin/rustc-1.97 do_tools=false skipabi=true skipmodule=true \
    skipdbg=true skipretpoline=true DEB_BUILD_OPTIONS=parallel=$(nproc) \
    debian/rules build-generic
env rustc=/usr/bin/rustc-1.97 do_tools=false skipabi=true skipmodule=true \
    skipdbg=true skipretpoline=true DEB_BUILD_OPTIONS=parallel=$(nproc) \
    fakeroot debian/rules binary-generic
env rustc=/usr/bin/rustc-1.97 do_tools=false skipabi=true skipmodule=true \
    skipdbg=true skipretpoline=true \
    fakeroot debian/rules binary-indep
```

`rustc=` is given because `debian.master/config/annotations` requires
`CONFIG_RUSTC_VERSION=109701`. A default `rustc` older than that stops the
config check.

`binary-indep` builds the architecture-independent header package. DKMS needs
it.

`build-generic` is run on its own, outside fakeroot. Under fakeroot every
file operation of the compile waits on the one `faked` daemon. Most CPUs sit
idle and the compile runs at about half the speed, whatever `-j` is.
`binary-generic` then only installs and packages what was built.

## Installing

```sh
sudo dpkg -i linux-modules-7.4.0-14-generic_*.deb \
             linux-main-modules-zfs-7.4.0-14-generic_*.deb \
             linux-main-modules-v4l2loopback-7.4.0-14-generic_*.deb \
             linux-image-unsigned-7.4.0-14-generic_*.deb \
             linux-headers-7.4.0-14_*.deb \
             linux-headers-7.4.0-14-generic_*.deb
```

With Secure Boot on, `linux-image-unsigned` will not boot.

### Secure Boot

This tree does not produce a signed build. Stock Ubuntu's signed kernel
(`linux-image-7.4.0-14-generic`) is made by a separate source (`linux-signed`)
that comes out of Canonical's signing service, so a kernel built here cannot
be shipped that way. To run with Secure Boot on, you have two choices.

- **Sign it yourself (MOK).** Make a key once, enrol it in the firmware, and
  sign the installed kernel image. You need `mokutil` and `sbsigntool`.

  ```sh
  openssl req -new -x509 -newkey rsa:2048 -keyout MOK.key -out MOK.crt \
      -nodes -days 36500 -subj "/CN=local kernel/"
  openssl x509 -in MOK.crt -outform DER -out MOK.der

  sudo mokutil --import MOK.der   # pick a password. On reboot the MOK
                                  # manager comes up to confirm the enrolment

  sudo sbsign --key MOK.key --cert MOK.crt \
      --output /boot/vmlinuz-7.4.0-14-generic /boot/vmlinuz-7.4.0-14-generic
  ```

  Every newly installed kernel image has to be signed again.

- **Turn Secure Boot off.** With it off in the firmware, the unsigned image
  boots as it is.
