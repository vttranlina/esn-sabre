<?php
namespace ESN\CardDAV;

use ESN\Utils\AuthTenant;
use ESN\Utils\TenantType;
use PHPUnit\Framework\Attributes\DataProvider;

require_once ESN_TEST_BASE . '/CardDAV/PluginTestBase.php';

class DomainMembersAccessTest extends PluginTestBase {
    private string $bookPath;
    private string $domainBookId;
    private const CARD = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:probe\r\nFN:Directory Secret\r\nEMAIL:secret@example.org\r\nEND:VCARD\r\n";

    function setUp(): void {
        parent::setUp();
        $this->esndb->domains->updateOne(['_id' => new \MongoDB\BSON\ObjectId(SERVER_MOCK_DOMAIN_ID)],
            ['$set' => ['administrators' => [['user_id' => new \MongoDB\BSON\ObjectId($this->userTestId2)]]]]);
        $this->domainBookId = $this->carddavBackend->createAddressBook('principals/domains/' . SERVER_MOCK_DOMAIN_ID,
            'domain-members', ['{DAV:}acl' => ['{DAV:}read'], '{http://open-paas.org/contacts}type' => 'group']);
        $this->carddavBackend->createCard($this->domainBookId, 'probe.vcf', self::CARD);
        $this->bookPath = '/addressbooks/' . SERVER_MOCK_DOMAIN_ID . '/domain-members';
        $this->server->addPlugin(new \ESN\CardDAV\Sharing\Plugin());
        $this->server->addPlugin(new \Sabre\CardDAV\VCFExportPlugin());
    }

    private function actor(bool $technical = false, ?string $userId = null): void {
        $this->authBackend->setAuthTenant(new AuthTenant($userId ?? $this->userTestId1, SERVER_MOCK_DOMAIN_ID,
            $technical ? TenantType::Technical : TenantType::User));
        $this->server->tree->markDirty('');
    }

    private function callDav(string $method, string $suffix = '', string $body = '', string $type = 'application/xml', string $accept = 'application/xml') {
        $this->server->tree->markDirty('');
        $request = \Sabre\HTTP\Sapi::createFromServerArray([
            'REQUEST_METHOD' => $method, 'REQUEST_URI' => $this->bookPath . $suffix,
            'HTTP_CONTENT_TYPE' => $type, 'HTTP_ACCEPT' => $accept, 'HTTP_DEPTH' => '1']);
        $request->setBody($body);
        return $this->request($request);
    }

    private function changeAccess(string $access) {
        $body = $access === 'restricted' ? '<d:acl xmlns:d="DAV:"/>'
            : '<d:acl xmlns:d="DAV:"><d:ace><d:principal><d:href>/principals/domains/' . SERVER_MOCK_DOMAIN_ID
                . '</d:href></d:principal><d:grant><d:privilege><d:read/></d:privilege></d:grant></d:ace></d:acl>';
        return $this->callDav('ACL', '', $body);
    }

    #[DataProvider('invalidAcls')]
    function testInvalidAclIsRejectedWithoutChangingAccess(string $body, int $status, string $condition = '') {
        $this->actor(true);
        $response = $this->callDav('ACL', '', $body);
        $this->assertEquals($status, $response->status, $response->getBodyAsString());
        if ($condition !== '') {
            $document = new \DOMDocument();
            $document->loadXML($response->getBodyAsString());
            $xpath = new \DOMXPath($document);
            $xpath->registerNamespace('d', 'DAV:');
            $this->assertSame(1, $xpath->query('/d:error/d:' . $condition)->length);
        }
        $this->actor();
        $this->assertEquals(200, $this->callDav('GET', '/probe.vcf')->status);
    }

    static function invalidAcls(): array {
        $ace = '<d:acl xmlns:d="DAV:"><d:ace><d:principal><d:href>/principals/domains/' . SERVER_MOCK_DOMAIN_ID
            . '</d:href></d:principal><d:grant><d:privilege>PRIVILEGE</d:privilege></d:grant>EXTRA</d:ace></d:acl>';
        return [
            'empty body' => ['', 400],
            'wrong XML root' => ['<d:not-acl xmlns:d="DAV:"/>', 400],
            'missing principal' => ['<d:acl xmlns:d="DAV:"><d:ace/></d:acl>', 400],
            'unknown privilege' => [str_replace(['PRIVILEGE', 'EXTRA'], ['<d:unknown/>', ''], $ace), 403, 'not-supported-privilege'],
            'unrecognized principal' => [str_replace(['PRIVILEGE', 'EXTRA', 'principals/domains/' . SERVER_MOCK_DOMAIN_ID], ['<d:read/>', '', 'principals/users/000000000000000000000000'], $ace), 403, 'recognized-principal'],
            'client-protected ACE' => [str_replace(['PRIVILEGE', 'EXTRA'], ['<d:read/>', '<d:protected/>'], $ace), 409, 'no-ace-conflict']
        ];
    }

    #[DataProvider('nonTechnicalPolicies')]
    function testOnlyTechnicalUsersMayChangeAcl(bool $administrator, string $policy) {
        $this->actor(false, $administrator ? $this->userTestId2 : $this->userTestId1);
        $response = $this->changeAccess($policy);
        $this->assertEquals(403, $response->status, $response->getBodyAsString());
    }

    static function nonTechnicalPolicies(): array {
        return [[false, 'restricted'], [false, 'members'], [true, 'restricted'], [true, 'members']];
    }

    function testAnotherDomainTechnicalTokenCannotChangeOrReadTheBook() {
        $foreignDomain = '54b64eadf6d7d8e41d263e7b';
        $this->esndb->domains->insertOne(['_id' => new \MongoDB\BSON\ObjectId($foreignDomain), 'name' => 'foreign.example']);
        $this->authBackend->setAuthTenant(new AuthTenant($this->userTestId1, $foreignDomain, TenantType::Technical));
        $this->assertEquals(403, $this->changeAccess('restricted')->status);
        $this->assertEquals(403, $this->callDav('GET', '/probe.vcf')->status);
        $this->actor();
        $this->assertEquals(200, $this->callDav('GET', '/probe.vcf')->status);
    }

    function testStandardAclRemainsUnsupportedOnPersonalAddressBooks() {
        $this->actor(true);
        $this->bookPath = '/addressbooks/' . $this->userTestId1 . '/book1';
        $this->assertEquals(409, $this->changeAccess('restricted')->status);
    }

    static function readRequests(): array {
        $requests = [
            'single card' => ['GET', '/probe.vcf', '', 'application/xml', 'application/xml'],
            'export' => ['GET', '?export', '', 'application/xml', 'text/vcard'],
            'JSON listing' => ['GET', '.json', '', 'application/json', 'application/json'],
            'JSON email lookup' => ['GET', '.json?email=secret%40example.org', '', 'application/json', 'application/json'],
            'PROPFIND' => ['PROPFIND', '', '<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>', 'application/xml', 'application/xml'],
            'addressbook-query' => ['REPORT', '', '<C:addressbook-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav"><D:prop><C:address-data/></D:prop></C:addressbook-query>', 'application/xml', 'application/xml'],
            'addressbook-multiget' => ['REPORT', '', '<C:addressbook-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav"><D:prop><C:address-data/></D:prop><D:href>/addressbooks/' . SERVER_MOCK_DOMAIN_ID . '/domain-members/probe.vcf</D:href></C:addressbook-multiget>', 'application/xml', 'application/xml'],
        ];
        $cases = [];
        foreach ($requests as $name => $request) {
            foreach ([false, true] as $administrator) {
                $cases[$name . ($administrator ? ' as admin' : ' as member')] = array_merge([$administrator], $request);
            }
        }
        return $cases;
    }

    #[DataProvider('readRequests')]
    function testRestrictionBlocksReadWithoutDeletingCards(bool $administrator, string $method, string $suffix, string $body, string $type, string $accept) {
        $this->actor(false, $administrator ? $this->userTestId2 : $this->userTestId1);
        $before = $this->callDav($method, $suffix, $body, $type, $accept);
        $this->assertContains($before->status, [200, 207], $before->getBodyAsString());
        $this->actor(true);
        $this->assertEquals(200, $this->changeAccess('restricted')->status);
        $this->actor(false, $administrator ? $this->userTestId2 : $this->userTestId1);
        $after = $this->callDav($method, $suffix, $body, $type, $accept);
        $this->assertEquals(403, $after->status, $after->getBodyAsString());
        $this->assertStringNotContainsString('secret@example.org', $after->getBodyAsString());
        $this->assertNotFalse($this->carddavBackend->getCard($this->domainBookId, 'probe.vcf'));
    }

    function testTechnicalAccessAndRestoreWorkWithEmptyMemberRights() {
        $this->actor(true);
        $this->assertEquals(200, $this->changeAccess('restricted')->status);
        $this->assertEquals(200, $this->changeAccess('restricted')->status);
        $this->assertEquals(200, $this->callDav('GET', '/probe.vcf')->status);
        $write = $this->callDav('PUT', '/new.vcf', str_replace('UID:probe', 'UID:new', self::CARD), 'text/vcard');
        $this->assertEquals(201, $write->status, $write->getBodyAsString());
        $this->actor();
        $this->assertEquals(403, $this->callDav('GET', '/new.vcf')->status);
        $this->actor(true);
        $this->assertEquals(200, $this->changeAccess('members')->status);
        $this->assertEquals(200, $this->changeAccess('members')->status);
        $this->actor();
        $this->assertEquals(200, $this->callDav('GET', '/probe.vcf')->status);
        $this->assertEquals(200, $this->callDav('GET', '/new.vcf')->status);
    }

    function testLegacyDelegationCannotBypassRestrictionInDirectOrAggregatedReads() {
        $this->carddavBackend->updateInvites($this->domainBookId, [new \Sabre\DAV\Xml\Element\Sharee([
            'href' => 'mailto:' . $this->userTestEmail3,
            'principal' => 'principals/users/' . $this->userTestId3,
            'access' => \Sabre\DAV\Sharing\Plugin::ACCESS_READ,
            'inviteStatus' => \Sabre\DAV\Sharing\Plugin::INVITE_ACCEPTED,
            'properties' => []
        ])]);
        $this->actor(false, $this->userTestId3);
        $this->assertEquals(200, $this->callDav('GET', '/probe.vcf')->status);
        $this->actor(true);
        $this->assertEquals(200, $this->changeAccess('restricted')->status);
        $this->actor(false, $this->userTestId3);
        $this->assertEquals(403, $this->callDav('GET', '/probe.vcf')->status);
        $mirrors = $this->carddavBackend->getSharedAddressBooksForUser('principals/users/' . $this->userTestId3);
        $this->assertCount(1, $mirrors);
        $mirror = new Sharing\SharedAddressBook($this->carddavBackend, $mirrors[0]);
        $this->assertSame([], $mirror->getACL());
        $this->assertSame([], $mirror->getChildACL());
        $request = \Sabre\HTTP\Sapi::createFromServerArray([
            'REQUEST_METHOD' => 'GET',
            'REQUEST_URI' => '/contacts/' . $this->userTestId3 . '.json?domainMember=true',
            'HTTP_ACCEPT' => 'application/json'
        ]);
        $this->server->tree->markDirty('');
        $response = $this->request($request);
        $this->assertEquals(200, $response->status, $response->getBodyAsString());
        $this->assertStringNotContainsString('secret@example.org', $response->getBodyAsString());
    }

    function testAggregatedListingStillWorksWhenTheDomainHasNoDirectory() {
        $this->carddavBackend->deleteAddressBook($this->domainBookId);
        $this->actor();
        $response = $this->makeRequest('GET', '/contacts/' . $this->userTestId1 . '.json?domainMember=true');
        $this->assertEquals(200, $response->status, $response->getBodyAsString());
        $this->assertStringNotContainsString('secret@example.org', $response->getBodyAsString());
    }

    function testAclCanGrantOnePrincipalAndIsReportedThroughPropfind() {
        $this->actor(true);
        $body = '<d:acl xmlns:d="DAV:"><d:ace><d:principal><d:href>/principals/users/' . $this->userTestId1
            . '</d:href></d:principal><d:grant><d:privilege><d:read/></d:privilege></d:grant></d:ace></d:acl>';
        $this->assertEquals(200, $this->callDav('ACL', '', $body)->status);
        $this->actor();
        $this->assertEquals(200, $this->callDav('GET', '/probe.vcf')->status);
        $this->actor(false, $this->userTestId2);
        $this->assertEquals(403, $this->callDav('GET', '/probe.vcf')->status);
        $this->actor(true);
        $response = $this->callDav('PROPFIND', '', '<d:propfind xmlns:d="DAV:"><d:prop><d:acl/></d:prop></d:propfind>');
        $this->assertEquals(207, $response->status);
        $this->assertStringContainsString('principals/users/' . $this->userTestId1, $response->getBodyAsString());
        $this->assertStringNotContainsString('principals/users/' . $this->userTestId2, $response->getBodyAsString());
    }

    private function editableAclFromPropfind(string $xml): string {
        $document = new \DOMDocument();
        $document->loadXML($xml);
        $xpath = new \DOMXPath($document);
        $xpath->registerNamespace('d', 'DAV:');
        $snapshot = new \DOMDocument();
        $root = $snapshot->createElementNS('DAV:', 'd:acl');
        $snapshot->appendChild($root);
        foreach ($xpath->query('/d:multistatus/d:response[1]/d:propstat/d:prop/d:acl/d:ace[not(d:protected) and not(d:inherited)]') as $ace) {
            $root->appendChild($snapshot->importNode($ace, true));
        }
        return $snapshot->saveXML();
    }

    function testSavedAclCanBeRestoredExactlyAfterRevocation() {
        $this->actor(true);
        $propfind = '<d:propfind xmlns:d="DAV:"><d:prop><d:acl/></d:prop></d:propfind>';
        $before = $this->callDav('PROPFIND', '', $propfind);
        $this->assertEquals(207, $before->status);
        $savedAcl = $this->editableAclFromPropfind($before->getBodyAsString());
        $this->assertStringContainsString('write', $savedAcl);
        $this->assertStringNotContainsString('technicalUser', $savedAcl);
        $this->assertEquals(200, $this->changeAccess('restricted')->status);
        $this->actor(false, $this->userTestId2);
        $this->assertEquals(403, $this->callDav('GET', '/probe.vcf')->status);
        $this->actor(true);
        $this->assertEquals(200, $this->callDav('ACL', '', $savedAcl)->status);
        $after = $this->callDav('PROPFIND', '', $propfind);
        $this->assertEquals(207, $after->status);
        $this->assertSame($savedAcl, $this->editableAclFromPropfind($after->getBodyAsString()));
        $this->actor(false, $this->userTestId2);
        $this->assertEquals(200, $this->callDav('GET', '/probe.vcf')->status);
        $this->assertEquals(204, $this->callDav('PROPPATCH', '.json', '{"dav:name":"Restored directory"}', 'application/json', 'application/json')->status);
    }

    function testAbstractPrivilegeIsRejectedWithItsStandardCondition() {
        $this->server->on('getSupportedPrivilegeSet', function($node, &$privileges) {
            $privileges['{urn:test}abstract'] = ['abstract' => true, 'aggregates' => []];
        });
        $this->actor(true);
        $body = '<d:acl xmlns:d="DAV:" xmlns:t="urn:test"><d:ace><d:principal><d:href>/principals/domains/'
            . SERVER_MOCK_DOMAIN_ID . '</d:href></d:principal><d:grant><d:privilege><t:abstract/></d:privilege></d:grant></d:ace></d:acl>';
        $response = $this->callDav('ACL', '', $body);
        $this->assertEquals(403, $response->status, $response->getBodyAsString());
        $this->assertStringContainsString('no-abstract', $response->getBodyAsString());
    }

}
