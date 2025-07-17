// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) 2018 Pablo Neira Ayuso <pablo@netfilter.org>
 * Copyright (c) 2024 Mediatek Inc.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <net/netfilter/nf_flow_table.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_core.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_FLOWOFFLOAD.h>

/*... 其他头文件 ...*/

static int nf_dev_fill_forward_path(const struct nf_flow_route *route,
				    struct net_device_path_stack *stack)
{
	const struct dst_entry *dst = route->tuple[dir].dst;
	struct net_device *dev = dst->dev;

	return dev_fill_forward_path(dev, ha, stack);
}

static int nf_dev_forward_path(struct nf_flow_route *route,
			       const struct nf_conn *ct,
			       enum ip_conntrack_dir dir,
			       struct net_device **devs)
{
	const struct dst_entry *dst = route->tuple[dir].dst;
	struct net_device_path_stack stack;
	struct net_device_path_ctx ctx = {
		.dev = dst->dev,
	};
	struct net_device_path_info info;
	int i;

	memset(&stack, 0, sizeof(stack));
	dev_fill_forward_path(dst->dev, &ctx, &stack);

	devs[!dir] = (struct net_device *)info.indev;
	if (!info.indev)
		return -ENOENT;

	route->tuple[!dir].in.ifindex = info.indev->ifindex;
	for (i = 0; i < info.num_encaps; i++) {
		route->tuple[!dir].in.encap[i].id = stack.path[i].encap.id;
		route->tuple[!dir].in.encap[i].proto = stack.path[i].encap.proto;
	}

	if (info.hw_outdev) {
		route->tuple[dir].out.hw_ifindex = info.hw_outdev->ifindex;
		route->tuple[dir].xmit_type = info.xmit_type;
	}

	return 0;
}

static int
xt_flowoffload_route_nat(struct sk_buff *skb, const struct nf_conn *ct,
			 const struct xt_action_param *par,
			 struct nf_flow_route *route, enum ip_conntrack_dir dir,
			 struct net_device **devs)
{
	struct dst_entry *this_dst = skb_dst(skb);
	struct dst_entry *other_dst = NULL;
	struct flowi fl;

	memset(&fl, 0, sizeof(fl));
	switch (xt_family(par)) {
	case NFPROTO_IPV4:
		fl.u.ip4.daddr = ct->tuplehash[!dir].tuple.src.u3.ip;
		fl.u.ip4.saddr = ct->tuplehash[dir].tuple.src.u3.ip;
		break;
	case NFPROTO_IPV6:
		fl.u.ip6.daddr = ct->tuplehash[!dir].tuple.src.u3.in6;
		fl.u.ip6.saddr = ct->tuplehash[dir].tuple.src.u3.in6;
		break;
	}

	nf_route(xt_net(par), &other_dst, &fl, false, xt_family(par));
	if (!other_dst)
		return -ENOENT;

	nf_default_forward_path(route, this_dst, dir, devs);
	nf_default_forward_path(route, other_dst, !dir, devs);

	if (route->tuple[dir].xmit_type == FLOW_OFFLOAD_XMIT_NEIGH &&
	    route->tuple[!dir].xmit_type == FLOW_OFFLOAD_XMIT_NEIGH) {
		if (nf_dev_forward_path(route, ct, dir, devs))
			return -ENOENT;
		if (nf_dev_forward_path(route, ct, !dir, devs))
			return -ENOENT;
	}

	return 0;
}

static int
xt_flowoffload_route_dir(struct sk_buff *skb, struct nf_flow_route *route,
			 const struct nf_conn *ct, enum ip_conntrack_dir dir,
			 const struct xt_action_param *par, int ifindex,
			 struct net_device **devs)
{
	struct dst_entry *this_dst = skb_dst(skb);
	struct dst_entry *dst = NULL;
	struct flowi fl;

	memset(&fl, 0, sizeof(fl));
	switch (xt_family(par)) {
	case NFPROTO_IPV4:
		fl.u.ip4.daddr = ct->tuplehash[!dir].tuple.src.u3.ip;
		fl.u.ip4.flowi4_oif = ifindex;
		break;
	case NFPROTO_IPV6:
		fl.u.ip6.saddr = ct->tuplehash[!dir].tuple.dst.u3.in6;
		fl.u.ip6.daddr = ct->tuplehash[!dir].tuple.src.u3.in6;
		fl.u.ip6.flowi6_oif = ifindex;
		break;
	}

	if (!dst_hold_safe(this_dst))
		return -ENOENT;

	nf_route(xt_net(par), &dst, &fl, false, xt_family(par));
	if (!dst) {
		dst_release(this_dst);
		return -ENOENT;
	}

	nf_default_forward_path(route, dst, dir, devs);

	return 0;
}

static int
xt_flowoffload_route_bridge(struct sk_buff *skb, const struct nf_conn *ct,
			    const struct xt_action_param *par,
			    struct nf_flow_route *route, enum ip_conntrack_dir dir,
			    struct net_device **devs)
{
	int ret;

	ret = xt_flowoffload_route_dir(skb, route, ct, dir, par,
				       devs[dir]->ifindex,
				       devs);
	if (ret)
		return ret;

	ret = xt_flowoffload_route_dir(skb, route, ct, !dir, par,
				       devs[!dir]->ifindex,
				       devs);
	if (ret)
		goto err_route_dir1;

	if (route->tuple[dir].xmit_type == FLOW_OFFLOAD_XMIT_NEIGH &&
	    route->tuple[!dir].xmit_type == FLOW_OFFLOAD_XMIT_NEIGH) {
		if (nf_dev_forward_path(route, ct, dir, devs) ||
		    nf_dev_forward_path(route, ct, !dir, devs)) {
			ret = -ENOENT;
			goto err_route_dir2;
		}
	}

	return 0;

err_route_dir2:
	dst_release(route->tuple[!dir].dst);
err_route_dir1:
	dst_release(route->tuple[dir].dst);
	return ret;
}

static unsigned int
flowoffload_tg(struct sk_buff *skb, const struct xt_action_param *par)
{
	const struct xt_flowoffload_target_info *info = par->targinfo;
	struct nf_flow_route route = {};
	enum ip_conntrack_dir dir;
	struct nf_conn *ct;
	struct net_device *devs[2] = {};
	struct flow_offload *flow;

	ct = nf_ct_get(skb, &ctinfo);
	if (!ct)
		return XT_CONTINUE;

	if (test_and_set_bit(IPS_OFFLOAD_BIT, &ct->status))
		return XT_CONTINUE;

	if (ct->status & IPS_NAT_MASK) {
		if (xt_flowoffload_route_nat(skb, ct, par, &route, dir, devs) < 0)
			goto err_flow_route;
	} else {
		if (xt_flowoffload_route_bridge(skb, ct, par, &route, dir, devs) < 0)
			goto err_flow_route;
	}

	flow = flow_offload_alloc(ct);
	if (!flow)
		goto err_flow_alloc;

	if (flow_offload_route_init(flow, &route) < 0)
		goto err_flow_add;

	if (flow_offload_add(xt_net(par), flow) < 0)
		goto err_flow_add;

	return XT_CONTINUE;

err_flow_add:
	flow_offload_free(flow);
err_flow_alloc:
	nf_flow_route_release(&route);
err_flow_route:
	clear_bit(IPS_OFFLOAD_BIT, &ct->status);
	return XT_CONTINUE;
}

/*... 其他函数和模块声明 ...*/

static struct xt_target flowoffload_tg_reg __read_mostly = {
	.name		= "FLOWOFFLOAD",
	.revision	= 0,
	.family		= NFPROTO_UNSPEC,
	.target		= flowoffload_tg,
	.targetsize	= sizeof(struct xt_flowoffload_target_info),
	.usersize	= offsetof(struct xt_flowoffload_target_info, priority),
	.me		= THIS_MODULE,
};

static int __init flowoffload_tg_init(void)
{
	return xt_register_target(&flowoffload_tg_reg);
}

static void __exit flowoffload_tg_exit(void)
{
	xt_unregister_target(&flowoffload_tg_reg);
}

module_init(flowoffload_tg_init);
module_exit(flowoffload_tg_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Pablo Neira Ayuso <pablo@netfilter.org>");
MODULE_DESCRIPTION("Xtables: Flow Offload");
MODULE_ALIAS("ipt_FLOWOFFLOAD");
MODULE_ALIAS("ip6t_FLOWOFFLOAD");