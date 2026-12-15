import { describe, expect, it } from 'vitest';
import type { Resource } from '@/api/types';
import { apiGroupMatches, scope } from '@/lib/model';

const identity = {
	scheme: { group: 'aws.amazon.com', version: 'v1', kind: 'Resource' },
	authorityId: '120424078857',
	immutableKey: 'aws/ec2/us-east-1/security-group/sg-0123456789'
};

describe('apiGroupMatches', () => {
	it('matches exact and wildcard API-group ownership', () => {
		expect(apiGroupMatches('example.io', 'example.io')).toBe(true);
		expect(apiGroupMatches('*.istio.io', 'networking.istio.io')).toBe(true);
		expect(apiGroupMatches('*.cilium.io', 'cilium.io')).toBe(true);
		expect(apiGroupMatches('*.istio.io', 'notistio.io')).toBe(false);
	});
});

describe('resource scope', () => {
	it('uses AWS region and VPC without changing Kubernetes cluster scope', () => {
		const securityGroup: Resource = {
			id: 'security-group',
			kind: 'aws/ec2-security-group',
			identity,
			assertions: [
				{
					claim: identity,
					kind: 'aws/ec2-security-group',
					pluginId: 'aws',
					sourceId: 'aws/120424078857/us-east-1',
					ruleId: 'aws.ec2.security-group',
					evidenceIds: [],
					attributes: { 'aws/region': 'us-east-1', 'aws/vpc-id': 'vpc-0123456789' }
				}
			]
		};

		expect(scope(securityGroup)).toBe('us-east-1 / vpc-0123456789');
		expect(scope({ ...securityGroup, kind: 'kubernetes/node', assertions: [] })).toBe(
			'cluster-scoped'
		);
	});
});
