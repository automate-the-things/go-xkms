// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package netguard

import "net/netip"

// metadataAddr is an address at which a cloud provider serves an instance its
// metadata or credentials, and the provider's page that states it.
type metadataAddr struct {
	addr   netip.Addr
	source string
}

// metadataAddrs are the cloud metadata addresses that are not link-local.
// The link-local ones, 169.254.169.254 first among them, are refused as a
// class (neverCalledClasses) and are not repeated here.
var metadataAddrs = []metadataAddr{
	// AWS EC2 instance metadata over IPv6.
	{netip.MustParseAddr("fd00:ec2::254"), "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html"},
	// AWS EKS Pod Identity agent, which hands out a pod's credentials.
	{netip.MustParseAddr("fd00:ec2::23"), "https://docs.aws.amazon.com/eks/latest/userguide/pod-id-agent-setup.html"},
	// Google Compute Engine metadata server over IPv6.
	{netip.MustParseAddr("fd20:ce::254"), "https://docs.cloud.google.com/compute/docs/metadata/querying-metadata"},
	// Oracle Cloud Infrastructure instance metadata over IPv6.
	{netip.MustParseAddr("fd00:c1::a9fe:a9fe"), "https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/gettingmetadata.htm"},
	// Oracle Cloud Infrastructure Compute Classic.
	{netip.MustParseAddr("192.0.0.192"), "https://docs.oracle.com/en/cloud/iaas-classic/compute-iaas-cloud/stcsg/retrieving-instance-metadata.html"},
	// Alibaba Cloud ECS, in shared address space.
	{netip.MustParseAddr("100.100.100.200"), "https://www.alibabacloud.com/help/en/ecs/user-guide/view-instance-metadata"},
	// Azure platform endpoint: a public address that only a virtual machine
	// in Azure reaches.
	{netip.MustParseAddr("168.63.129.16"), "https://learn.microsoft.com/en-us/azure/virtual-network/what-is-ip-address-168-63-129-16"},
	// Scaleway instance metadata over IPv6.
	{netip.MustParseAddr("fd00:42::42"), "https://www.scaleway.com/en/docs/instances/how-to/use-cloud-init/"},
	// Akamai (Linode) metadata service over IPv6.
	{netip.MustParseAddr("fd00:a9fe:a9fe::1"), "https://techdocs.akamai.com/cloud-computing/docs/metadata-service-api"},
}
