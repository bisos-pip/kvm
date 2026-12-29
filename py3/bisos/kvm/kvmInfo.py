# -*- coding: utf-8 -*-

""" #+begin_org
* ~[Summary]~ :: =PyLib= The facts of the kvm capability: where it may be materialized, its apt packages, its pkgd
  units, its programs and files, and libvirt's default network. Read by kvm-sbom.pcs, kvm-cbs.pcs and
  kvm-assemble.cs.
#+end_org """

####+BEGIN: b:py3:cs:file/dblockControls :classification "pyLibPure"
""" #+begin_org
* [[elisp:(org-cycle)][| /Control Parameters Of This File/ |]] :: dblk ctrls classifications=pyLibPure
#+BEGIN_SRC emacs-lisp
(setq-local b:dblockControls t) ; (setq-local b:dblockControls nil)
(put 'b:dblockControls 'py3:cs:Classification "pyLibPure") ; one of cs-mu, cs-u, cs-lib, bpf-lib, pyLibPure
#+END_SRC
#+RESULTS:
: cs-mu
#+end_org """
####+END:

####+BEGIN: b:prog:file/proclamations :outLevel 1
""" #+begin_org
* *[[elisp:(org-cycle)][| Proclamations |]]* :: Libre-Halaal Software --- Part Of BISOS ---  Poly-COMEEGA Format.
** This is Libre-Halaal Software. © Neda Communications, Inc. Subject to AGPL.
** It is part of BISOS (ByStar Internet Services OS)
** Best read and edited  with Blee in Poly-COMEEGA (Polymode Colaborative Org-Mode Enhance Emacs Generalized Authorship)
#+end_org """
####+END:

####+BEGIN: b:prog:file/particulars :authors ("./inserts/authors-mb.org")
""" #+begin_org
* *[[elisp:(org-cycle)][| Particulars |]]* :: This File, Authors, version
** This File: /bisos/git/auth/bxRepos/bisos-pip/kvm/py3/bisos/kvm/kvmInfo.py
** File True Name: /bisos/git/auth/bxRepos/bisos-pip/kvm/py3/bisos/kvm/kvmInfo.py
** Authors: Mohsen BANAN, http://mohsen.banan.1.byname.net/contact
#+end_org """
####+END:

""" #+begin_org
* [[elisp:(org-cycle)][| ~Description~ |]] :: The kvm capability: a bare-metal platform (PlatformModel =pure=) becomes a Host of
  kvm guests (=host.kvm=, which is what bisos.platform then detects). From =lcaKvmBinsPrep.sh= (bsip), with Debian
  13's package names: there is no =qemu-kvm= (=qemu-system-x86= has the =kvm= link).
** platformModels: =pure= and =host.kvm= only --- never in a guest (nested virtualization) nor a container.
   Everything is installed there, the GUI (virt-manager) and the guest-image tools (libguestfs-tools) included.
** pkgdUnits: Debian 13's libvirt (11.3) runs the monolithic =libvirtd=, socket-activated.
** groups (=libvirt=, =kvm=): added by kvm-assemble.cs to the platform accounts that get a capability's
   groups (bisos.banna platformAccts: bisos, bystar), through bisos.capability cba_groups (Mohsen,
   2026-12-29; replaces "reported, not set"). Membership is close to root-equivalent.
** Pure Python: no imports.
#+end_org """

platformModels = ["pure", "host.kvm"]

# (apt package, why) --- lcaKvmBinsPrep.sh's pkgsList_DEBIAN_13, with Debian 13's names, plus what a Host needs
aptPkgs = [
    ("qemu-system-x86", "the hypervisor, qemu-system-x86_64 (and the kvm link); was qemu-kvm"),
    ("qemu-utils", "qemu-img: guest disk images"),
    ("libvirt-daemon-system", "libvirtd, its system configuration and the default network"),
    ("libvirt-clients", "virsh"),
    ("bridge-utils", "brctl: bridges onto the site's network (configured by the site, not here)"),
    ("virtinst", "virt-install: guests from the command line"),
    ("virt-manager", "the GUI"),
    ("libguestfs-tools", "virt-customize, guestfish: guest-image tools"),
    ("ovmf", "UEFI firmware for guests"),
]

pkgdUnits = ["libvirtd.socket", "libvirtd.service"]

# (program, the apt package that provides it); the sbin ones are looked for in /usr/sbin too
programs = [
    ("qemu-system-x86_64", "qemu-system-x86"),
    ("qemu-img", "qemu-utils"),
    ("libvirtd", "libvirt-daemon"),
    ("virsh", "libvirt-clients"),
    ("brctl", "bridge-utils"),
    ("virt-install", "virtinst"),
    ("virt-manager", "virt-manager"),
    ("virt-customize", "guestfs-tools"),
    ("guestfish", "guestfish"),
]

files = [
    ("/usr/share/OVMF/OVMF_CODE_4M.fd", "ovmf"),
]

kvmDevice = "/dev/kvm"
cpuFlags = ("vmx", "svm")       # Intel VT-x, AMD-V: virtualization enabled in the firmware
groups = ("libvirt", "kvm")     # created by libvirt-daemon-system and udev; for bisos.banna platformAccts

defaultNetwork = "default"      # libvirt's NAT network (virbr0), set to autostart by kvm-assemble.cs
libvirtUri = "qemu:///system"


####+BEGIN: b:py3:cs:framework/endOfFile :basedOn "classification"
""" #+begin_org
* [[elisp:(org-cycle)][| *End-Of-Editable-Text* |]] :: emacs and org variables and control parameters
#+end_org """

#+STARTUP: showall

### local variables:
### no-byte-compile: t
### end:
####+END:
