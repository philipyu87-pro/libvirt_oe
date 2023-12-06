用于虚拟化的 Libvirt API
========================

Libvirt 提供了一个可移植、长期稳定的 C API，用于管理许多操作系统提供的虚拟化技术。它包括对 QEMU、KVM、Xen、LXC、bhyve、Virtuozzo、VMware vCenter 和 ESX、VMware Desktop、Hyper-V、VirtualBox 以及 POWER Hypervisor 的支持。

对于其中一些虚拟化管理程序，Libvirt 提供了一个有状态的管理守护进程，在虚拟化主机上运行，允许非特权本地用户和远程用户通过 API 进行访问。

分层包将 libvirt C API 绑定到其他语言中，包括Python、Perl、PHP、Go、Java、OCaml，以及映射到对象系统如GObject、CIM和SNMP。

关于 libvirt 项目的更多信息可以在网站上找到：

https://libvirt.org

许可证
======

libvirt C API 是根据 GNU Lesser General Public License 第 2.1 版（或更高版本）的条款进行分发。一些非 C 库部分的代码可能采用更严格的 GNU General Public License 第 2.0 版（或更高版本）。有关完整的许可证条款和条件，请参阅 COPYING.LESSER 和 COPYING 文件。

安装
====

有关构建和安装 libvirt 的说明可在网站上找到：

https://libvirt.org/compiling.html

贡献
====

libvirt 项目欢迎以多种方式进行贡献。对于大多数组件，最好的贡献方式是将补丁发送到主要开发邮件列表。有关此方面的进一步指导，请访问网站：

https://libvirt.org/contribute.html

联系方式
========

libvirt 项目有两个主要的邮件列表：

libvirt-users@redhat.com（用于用户讨论）
libvir-list@redhat.com（仅用于开发）
有关联系项目的详细信息，请访问网站：

https://libvirt.org/contact.html
