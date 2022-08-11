/*
 * huawei_stratovirt_conf.c: huawei stratovirt conf functions
 *
 * Copyright (C) 2022-2022 HUAWEI, Inc.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library.  If not, see
 * <http://www.gnu.org/licenses/>.
 *
 */

#include <config.h>

#include "stratovirt_conf.h"
#include "stratovirt_process.h"

#include "configmake.h"
#include "virlog.h"
#include "virutil.h"

VIR_LOG_INIT("stratovirt.stratovirt_conf");

static virClassPtr virStratoVirtDriverConfigClass;
static void virStratoVirtDriverConfigDispose(void *obj);

static int virStratoVirtConfigOnceInit(void)
{
    if (!VIR_CLASS_NEW(virStratoVirtDriverConfig, virClassForObject()))
        return -1;
    return 0;
}

VIR_ONCE_GLOBAL_INIT(virStratoVirtConfig);

static void virStratoVirtDriverConfigDispose(void *obj)
{
    virStratoVirtDriverConfigPtr cfg = obj;

    g_free(cfg->stateDir);
    g_free(cfg->logDir);
}


virCapsPtr
virStratoVirtCapsInit(void)
{
    virCapsPtr caps;
    virCapsGuest *guest;

    if ((caps = virCapabilitiesNew(virArchFromHost(),
                                   false, false)) == NULL)
        goto error;

    if (!(caps->host.numa = virCapabilitiesHostNUMANewHost()))
        goto error;

    if (virCapabilitiesInitCaches(caps) < 0)
        goto error;

    if (!(caps->host.numa = virCapabilitiesHostNUMANewHost()))
        goto error;

    guest = virCapabilitiesAddGuest(caps, VIR_DOMAIN_OSTYPE_HVM,
                                    caps->host.arch, NULL, NULL, 0, NULL);

    virCapabilitiesAddGuestDomain(guest, VIR_DOMAIN_VIRT_KVM, NULL, NULL, 0, NULL);

    return caps;

 error:
    virObjectUnref(caps);
    return NULL;
}

virCapsPtr
virStratoVirtDriverGetCapabilities(virStratoVirtDriverPtr driver, bool refresh)
{
    virCapsPtr ret = NULL;
    if (refresh) {
        virCapsPtr caps = NULL;
        if ((caps = virStratoVirtCapsInit()) == NULL)
            return NULL;

        stratovirtDriverLock(driver);
        virObjectUnref(driver->caps);
        driver->caps = caps;
    } else {
        stratovirtDriverLock(driver);

        if (driver->caps == NULL || driver->caps->nguests == 0){
            stratovirtDriverUnlock(driver);
            return virStratoVirtDriverGetCapabilities(driver, true);
        }
    }

    ret = virObjectRef(driver->caps);
    stratovirtDriverUnlock(driver);
    return ret;
}

virStratoVirtDriverConfigPtr virStratoVirtDriverConfigNew(bool privileged,
                                                          const char *root)
{
    virStratoVirtDriverConfigPtr cfg = NULL;

    if (virStratoVirtConfigInitialize() < 0)
        return NULL;

    if (!(cfg = virObjectNew(virStratoVirtDriverConfigClass)))
       return NULL;

    if (root) {
        cfg->uri = g_strdup_printf("stratovirt:///embed?root=%s", root);
        cfg->root = g_strdup(root);
    } else {
        cfg->uri = g_strdup(privileged ? "stratovirt:///system" : "stratovirt:///session");
    }

    if (privileged) {
        if (virGetUserID(STRATOVIRT_USER, &cfg->user) < 0)
            return NULL;
        if (virGetGroupID(STRATOVIRT_GROUP, &cfg->group) < 0)
            return NULL;
    } else {
        cfg->user = (uid_t)-1;
        cfg->group = (gid_t)-1;
    }
    cfg->dynamicOwnership = privileged;
    cfg->rememberOwner = privileged;

    cfg->cgroupControllers = -1;

    if (root != NULL){
        cfg->logDir = g_strdup_printf("%s/log/stratovirt", root);
        cfg->swtpmLogDir = g_strdup_printf("%s/log/swtpm", root);
        cfg->configBaseDir = g_strdup_printf("%s/etc", root);
        cfg->stateDir = g_strdup_printf("%s/run/stratovirt", root);
        cfg->swtpmStateDir = g_strdup_printf("%s/run/swtpm", root);
        cfg->cacheDir = g_strdup_printf("%s/cache/stratovirt", root);
        cfg->libDir = g_strdup_printf("%s/lib/stratovirt", root);
        cfg->swtpmStorageDir = g_strdup_printf("%s/lib/swtpm", root);

        cfg->saveDir = g_strdup_printf("%s/save", cfg->libDir);
        cfg->snapshotDir = g_strdup_printf("%s/snapshot", cfg->libDir);
        cfg->checkpointDir = g_strdup_printf("%s/checkpoint", cfg->libDir);
        cfg->autoDumpPath = g_strdup_printf("%s/dump", cfg->libDir);
        cfg->channelTargetDir = g_strdup_printf("%s/channel/target", cfg->libDir);
        cfg->nvramDir = g_strdup_printf("%s/nvram", cfg->libDir);
        cfg->memoryBackingDir = g_strdup_printf("%s/ram", cfg->libDir);
    } else if (privileged) {
        cfg->logDir = g_strdup_printf("%s/log/libvirt/stratovirt", LOCALSTATEDIR);
        cfg->swtpmLogDir = g_strdup_printf("%s/log/swtpm/libvirt/stratovirt",
                                           LOCALSTATEDIR);

        cfg->configBaseDir = g_strdup(SYSCONFDIR "/libvirt");

        cfg->stateDir = g_strdup_printf("%s/libvirt/stratovirt", RUNSTATEDIR);

        cfg->swtpmStateDir = g_strdup_printf("%s/libvirt/stratovirt/swtpm", RUNSTATEDIR);

        cfg->cacheDir = g_strdup_printf("%s/cache/libvirt/stratovirt", LOCALSTATEDIR);

        cfg->libDir = g_strdup_printf("%s/lib/libvirt/stratovirt", LOCALSTATEDIR);
        cfg->saveDir = g_strdup_printf("%s/save", cfg->libDir);
        cfg->snapshotDir = g_strdup_printf("%s/snapshot", cfg->libDir);
        cfg->checkpointDir = g_strdup_printf("%s/checkpoint", cfg->libDir);
        cfg->autoDumpPath = g_strdup_printf("%s/dump", cfg->libDir);
        cfg->channelTargetDir = g_strdup_printf("%s/channel/target", cfg->libDir);
        cfg->nvramDir = g_strdup_printf("%s/nvram", cfg->libDir);
        cfg->memoryBackingDir = g_strdup_printf("%s/ram", cfg->libDir);
        cfg->swtpmStorageDir = g_strdup_printf("%s/lib/libvirt/swtpm",
                                               LOCALSTATEDIR);
        if (!virDoesUserExist("tss") ||
            virGetUserID("tss", &cfg->swtpm_user) < 0)
            cfg->swtpm_user = 0; /* fall back to root */
        if (!virDoesGroupExist("tss") ||
            virGetGroupID("tss", &cfg->swtpm_group) < 0)
            cfg->swtpm_group = 0; /* fall back to root */
    } else {
        g_autofree char *rundir = NULL;
        g_autofree char *cachedir = NULL;

        cachedir = virGetUserCacheDirectory();

        cfg->logDir = g_strdup_printf("%s/stratovirt/log", cachedir);
        cfg->swtpmLogDir = g_strdup_printf("%s/stratovirt/log", cachedir);
        cfg->cacheDir = g_strdup_printf("%s/stratovirt/cache", cachedir);

        rundir = virGetUserRuntimeDirectory();
        cfg->stateDir = g_strdup_printf("%s/stratovirt/run", rundir);

        cfg->swtpmStateDir = g_strdup_printf("%s/swtpm", cfg->stateDir);

        cfg->configBaseDir = virGetUserConfigDirectory();

        cfg->libDir = g_strdup_printf("%s/stratovirt/lib", cfg->configBaseDir);
        cfg->saveDir = g_strdup_printf("%s/stratovirt/save", cfg->configBaseDir);
        cfg->snapshotDir = g_strdup_printf("%s/stratovirt/snapshot", cfg->configBaseDir);
        cfg->checkpointDir = g_strdup_printf("%s/stratovirt/checkpoint",
                                             cfg->configBaseDir);
        cfg->autoDumpPath = g_strdup_printf("%s/stratovirt/dump", cfg->configBaseDir);
        cfg->channelTargetDir = g_strdup_printf("%s/stratovirt/channel/target",
                                                cfg->configBaseDir);
        cfg->nvramDir = g_strdup_printf("%s/stratovirt/nvram", cfg->configBaseDir);
        cfg->memoryBackingDir = g_strdup_printf("%s/stratovirt/ram", cfg->configBaseDir);
        cfg->swtpmStorageDir = g_strdup_printf("%s/stratovirt/swtpm",
                                               cfg->configBaseDir);
    }

    if (privileged) {
        if (!virDoesUserExist("tss") ||
            virGetUserID("tss", &cfg->swtpm_user) < 0)
            cfg->swtpm_user = 0; /* fall back to root */
        if (!virDoesGroupExist("tss") ||
            virGetGroupID("tss", &cfg->swtpm_group) < 0)
            cfg->swtpm_group = 0; /* fall back to root */
    } else {
        cfg->swtpm_user = (uid_t)-1;
        cfg->swtpm_group = (gid_t)-1;
    }

    cfg->configDir = g_strdup_printf("%s/stratovirt", cfg->configBaseDir);
    cfg->autostartDir = g_strdup_printf("%s/stratovirt/autostart", cfg->configBaseDir);
    cfg->slirpStateDir = g_strdup_printf("%s/slirp", cfg->stateDir);
    cfg->dbusStateDir = g_strdup_printf("%s/dbus", cfg->stateDir);

    cfg->vncListen = g_strdup(VIR_LOOPBACK_IPV4_ADDR);
    cfg->spiceListen = g_strdup(VIR_LOOPBACK_IPV4_ADDR);

    cfg->remotePortMin = 5900;
    cfg->remotePortMax = 65535;

    cfg->webSocketPortMin = 5700;
    cfg->webSocketPortMax = 65535;

    cfg->migrationPortMin = 49152;
    cfg->migrationPortMax = 49215;

    if (privileged &&
        virFileFindHugeTLBFS(&cfg->hugetlbfs, &cfg->nhugetlbfs) < 0) {
        if (virGetLastErrorCode() != VIR_ERR_NO_SUPPORT)
            return NULL;
    }

    cfg->securityDefaultConfined = true;
    cfg->securityRequireConfined = false;

    cfg->keepAliveInterval = 5;
    cfg->keepAliveCount = 5;
    cfg->seccompSandbox = -1;

    cfg->logTimestamp = true;
    cfg->glusterDebugLevel = 4;
    cfg->stdioLogD = true;

    if (!(cfg->namespaces = virBitmapNew(1)))
        return NULL;

    if (privileged &&
        stratovirtDom.stratovirtDomainNamespaceAvailable(0) &&
        virBitmapSetBit(cfg->namespaces, 0) < 0)
        return NULL;

    return g_steal_pointer(&cfg);
}

virStratoVirtDriverConfigPtr virStratoVirtDriverGetConfig(virStratoVirtDriverPtr driver)
{
    virStratoVirtDriverConfigPtr conf;
    stratovirtDriverLock(driver);
    conf = virObjectRef(driver->config);
    stratovirtDriverUnlock(driver);
    return conf;
}

virDomainXMLPrivateDataCallbacks *virStratoVirtDriverPrivateDataCallbacks(void) {
    return &virQEMUDriverPrivateDataCallbacks;
}

virDomainXMLOptionPtr stratovirtDomainXMLConfInit(virStratoVirtDriverPtr driver)
{
    virStratoVirtDriverDomainDefParserConfig.priv = driver;
    return virDomainXMLOptionNew(&virStratoVirtDriverDomainDefParserConfig,
                                 virStratoVirtDriverPrivateDataCallbacks(),
                                 NULL, NULL, NULL);
}

char *
stratovirtGetBaseHugepagePath(virHugeTLBFSPtr hugepage)
{
    char *ret;

    ret = g_strdup_printf("%s/libvirt/stratovirt", hugepage->mnt_dir);

    return ret;
}

void
stratovirtGetMemoryBackingBasePath(virStratoVirtDriverConfigPtr cfg,
                                   char **path)
{
    *path = g_strdup_printf("%s/libvirt/stratovirt", cfg->memoryBackingDir);
}

virStratoVirtConf stratovirtconf = {
    .virStratoVirtDriverConfigLoadFile = virQEMUDriverConfigLoadFile,
    .virStratoVirtDriverConfigValidate = virQEMUDriverConfigValidate,
    .virStratoVirtDriverConfigSetDefaults = virQEMUDriverConfigSetDefaults,
    .stratovirtSharedDeviceEntryFree = qemuSharedDeviceEntryFree,
    .stratovirtMigrationDstErrorInit = qemuMigrationDstErrorInit,
    .virStratoVirtCapsCacheNew = virQEMUCapsCacheNew,
};
