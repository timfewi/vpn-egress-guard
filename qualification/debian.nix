# Debian virtual machine with its own kernel, systemd and nscd. Nix only builds
# the disk and starts QEMU. The guest has no network device.
{ pkgs, package }:
let
  inherit (pkgs) lib vmTools;
  distribution = vmTools.debDistros.debian13x86_64;
  image = vmTools.makeImageFromDebDist (
    distribution
    // {
      name = "guard-debian-13";
      packagesLists = [ (lib.head distribution.packagesLists) ];
      packages = [
        "base-files"
        "base-passwd"
        "bash"
        "coreutils"
        "dash"
        "debianutils"
        "diffutils"
        "dpkg"
        "findutils"
        "grep"
        "gzip"
        "hostname"
        "init-system-helpers"
        "initramfs-tools"
        "iproute2"
        "kmod"
        "libc-bin"
        "linux-image-amd64"
        "login"
        "mawk"
        "mount"
        "nftables"
        "nscd"
        "passwd"
        "perl-base"
        "python3"
        "sed"
        "systemd"
        "systemd-sysv"
        "tar"
        "udev"
        "util-linux"
      ];
      memSize = 2048;
      postInstall = ''
        mkdir -p /mnt/lab
        cat > /mnt/etc/systemd/system/lab.service <<'UNIT'
        [Unit]
        After=nscd.service
        SuccessAction=poweroff-force
        FailureAction=poweroff-force

        [Service]
        Type=oneshot
        ExecStart=/usr/bin/mount -t 9p -o trans=virtio,version=9p2000.L,ro lab /lab
        ExecStart=/bin/sh -c 'exec python3 -IB /lab/guest.py > /dev/virtio-ports/lab 2>&1'
        UNIT
        mkdir -p /mnt/etc/systemd/system/multi-user.target.wants
        ln -s ../lab.service /mnt/etc/systemd/system/multi-user.target.wants/lab.service
        PATH=/usr/sbin:/usr/bin:/sbin:/bin $(type -tP chroot) /mnt update-initramfs -c -k all
        cp /mnt/boot/vmlinuz-* $out/vmlinuz
        cp /mnt/boot/initrd.img-* $out/initrd
      '';
    }
  );
  simulator = package.overrideAttrs {
    pname = "guard-sim";
    cargoBuildType = "debug";
    cargoBuildFlags = [
      "--example"
      "guard-sim"
    ];
    doCheck = false;
    installPhase = "install -D target/*/debug/examples/guard-sim $out/bin/guard-sim";
  };
  request = pkgs.writeText "policy-request.json" (
    builtins.toJSON {
      kind = "policy_text";
      links = {
        dhcp = {
          interface = "net0";
          router = "192.168.42.1";
          user = 1000;
        };
        recovery4 = "100.64.0.1";
        recovery6 = "fd7a:115c:a1e0::1";
        bootstrap4 = "9.9.9.9";
        bootstrap6 = "2620:fe::fe";
        transport = [ ];
      };
    }
  );
  lab = pkgs.runCommand "guard-debian-lab" { nativeBuildInputs = [ pkgs.jq ]; } ''
    mkdir $out
    cp -r ${../systemd} $out/systemd
    cp ${./debian_guest.py} $out/guest.py
    ${simulator}/bin/guard-sim < ${request} | jq -er . > $out/policy.nft
  '';
in
pkgs.runCommand "guard-debian-lookup"
  {
    requiredSystemFeatures = [ "kvm" ];
    passthru = { inherit image lab; };
  }
  ''
    timeout 120 ${pkgs.qemu_kvm}/bin/qemu-system-x86_64 \
      -machine accel=kvm -cpu host -smp 2 -m 1024 -nic none -display none -no-reboot \
      -kernel ${image}/vmlinuz -initrd ${image}/initrd \
      -append "root=/dev/vda rw console=ttyS0 systemd.unit=multi-user.target" \
      -drive file=${image}/disk-image.qcow2,if=virtio,snapshot=on \
      -virtfs local,path=${lab},mount_tag=lab,security_model=none,readonly=on \
      -device virtio-serial -chardev file,id=lab,path=report \
      -device virtserialport,chardev=lab,name=lab \
      -serial file:console || true
    cat report
    if ! grep -qx 'RESULT passed' report; then
      tail -n 60 console
      exit 1
    fi
    cp report $out
  ''
