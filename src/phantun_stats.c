// SPDX-License-Identifier: GPL-2.0-or-later
//
// Copyright (C) 2026 Bin Jin. All Rights Reserved.
#include <linux/cpumask.h>
#include <linux/kernel.h>
#include <linux/kobject.h>
#include <linux/module.h>
#include <linux/percpu.h>
#include <linux/sysfs.h>

#include "phantun.h"
#include "phantun_stats.h"

static DEFINE_PER_CPU(s64[PHT_STAT_COUNT], pht_stats);
static struct kobject *pht_stats_kobj;

/* Sums are not snapshots: concurrent updates on other CPUs can be missed
 * mid-read. Only flows_current mixes inc/dec across CPUs, so a mid-flight
 * read can transiently sum negative; clamp instead of exposing a huge u64.
 */
static u64 pht_stats_sum(enum pht_stat_id id) {
    s64 total = 0;
    int cpu;

    for_each_possible_cpu(cpu) total += per_cpu(pht_stats, cpu)[id];

    return total < 0 ? 0 : (u64)total;
}

#define PHT_STAT_ATTR(_name, _id)                                                                  \
    static ssize_t _name##_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf) {    \
        return sysfs_emit(buf, "%llu\n", (unsigned long long)pht_stats_sum(_id));                  \
    }                                                                                              \
    static struct kobj_attribute _name##_attr = __ATTR_RO(_name);

PHT_STAT_LIST(PHT_STAT_ATTR)

#define PHT_STAT_ATTR_ENTRY(_name, _id) &_name##_attr.attr,

static struct attribute *pht_stats_attrs[] = {
    PHT_STAT_LIST(PHT_STAT_ATTR_ENTRY) /* one "&name_attr.attr," per counter */
    NULL,
};

static const struct attribute_group pht_stats_group = {
    .name = "stats",
    .attrs = pht_stats_attrs,
};

/* Only called from module init before the pernet hooks are registered, so no
 * updater can race the plain per-CPU stores.
 */
void pht_stats_reset(void) {
    unsigned int i;
    int cpu;

    for_each_possible_cpu(cpu) {
        for (i = 0; i < PHT_STAT_COUNT; i++)
            per_cpu(pht_stats, cpu)[i] = 0;
    }
}

void pht_stats_inc(enum pht_stat_id id) {
    if (id >= PHT_STAT_COUNT)
        return;

    this_cpu_inc(pht_stats[id]);
}

void pht_stats_add(enum pht_stat_id id, unsigned int count) {
    if (id >= PHT_STAT_COUNT)
        return;

    this_cpu_add(pht_stats[id], count);
}

void pht_stats_dec(enum pht_stat_id id) {
    if (id >= PHT_STAT_COUNT)
        return;

    this_cpu_dec(pht_stats[id]);
}

int pht_stats_init_sysfs(void) {
    int ret;

    pht_stats_kobj = &THIS_MODULE->mkobj.kobj;
    ret = sysfs_create_group(pht_stats_kobj, &pht_stats_group);
    if (ret)
        pht_pr_err("failed to create stats sysfs group: %d\n", ret);
    return ret;
}

void pht_stats_exit_sysfs(void) {
    if (!pht_stats_kobj)
        return;

    sysfs_remove_group(pht_stats_kobj, &pht_stats_group);
    pht_stats_kobj = NULL;
}
