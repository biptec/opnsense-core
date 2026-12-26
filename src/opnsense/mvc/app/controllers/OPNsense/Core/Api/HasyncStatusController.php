<?php

/*
 * Copyright (c) 2024 Deciso B.V.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\Core\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Core\Hasync;

/**
 * Class HasyncStatusController
 * @package OPNsense\Core
 */
class HasyncStatusController extends ApiControllerBase
{
    private function remoteServiceAction($action, $service, $service_id)
    {
        $backend = new Backend();
        $backend->configdRun('system ha exec exec_sync');
        $backend->configdRun('system ha exec reload_templates');
        return json_decode($backend->configdpRun('system ha exec', [$action, $service, $service_id]), true);
    }

    public function versionAction()
    {
        return json_decode((new Backend())->configdRun('system ha exec version'), true);
    }

    private function selectedSyncItems(): array
    {
        $options = json_decode((new Backend())->configdRun('system ha options'), true);
        if (!is_array($options)) {
            return [];
        }
        $selected = array_filter(explode(',', (string)(new Hasync())->syncitems));
        return array_intersect_key($options, array_flip($selected));
    }

    public function servicesAction()
    {
        $data = json_decode((new Backend())->configdRun('system ha services_cached'), true);
        $records = !empty($data['response']) ? $data['response'] : [];
        foreach ($this->selectedSyncItems() as $item => $description) {
            $matched = false;
            foreach ($records as &$record) {
                if (strcasecmp(trim((string)($record['description'] ?? '')), trim((string)$description)) === 0) {
                    $record['sync_item'] = $item;
                    $matched = true;
                    break;
                }
            }
            unset($record);
            if (!$matched) {
                $records[] = [
                    'name' => $item,
                    'description' => $description,
                    'sync_item' => $item,
                    'nocheck' => true,
                ];
            }
        }
        return $this->searchRecordsetBase($records, null, null, function (&$record) {
            $record['uid'] = $record['name'] ?? '';
            if (!empty($record['id'])) {
                $record['uid'] .= '_' . $record['id'];
            }
            return true;
        });
    }

    /**
     * Discover the configured HA peer and selectable categories, including on
     * a secondary with no persistent configuration synchronization target.
     */
    /**
     * Read the receiver-local CARP skew without relying on a configured
     * outbound XMLRPC target. Used by node bootstrap and operational checks.
     */
    public function localCarpSkewAction()
    {
        if (!$this->request->isGet()) {
            return ['status' => 'failed', 'message' => 'GET required'];
        }
        $value = (string)(Config::getInstance()->object()->hasync->local_endpoint_carp_advskew ?? '');
        return ['status' => 'ok', 'value' => $value];
    }

    /**
     * Bootstrap and operator API for one node-local CARP setting only.
     * Does not trigger XMLRPC, alter HA credentials, or reset other settings.
     */
    public function setLocalCarpSkewAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => 'POST required'];
        }
        $this->throwReadOnly();
        $value = $this->request->getPost('value');
        if (!is_string($value) || !preg_match('/^(0|[1-9][0-9]{0,2})$/D', $value) ||
            (int)$value > 254) {
            return ['status' => 'failed', 'message' => 'local endpoint CARP advskew must be an integer between 0 and 254'];
        }

        $config = Config::getInstance();
        $config->lock();
        $hasync = $config->object()->hasync;
        if ((string)($hasync->local_endpoint_carp_advskew ?? '') !== $value) {
            $hasync->local_endpoint_carp_advskew = $value;
            $config->save();
        }
        return ['status' => 'ok', 'value' => $value];
    }

    public function peerAction()
    {
        if (!$this->request->isGet()) {
            return ['status' => 'failed', 'message' => 'GET required'];
        }
        $model = new Hasync();
        $target = trim((string)$model->pfsyncpeerip);
        if ($target !== '' && filter_var($target, FILTER_VALIDATE_IP) === false) {
            return ['status' => 'failed', 'message' => 'HA pfsync peer is not a valid IP address'];
        }
        return [
            'status' => 'ok',
            'target' => $target,
            'items' => $this->selectedSyncItems(),
        ];
    }

    /** Bootstrap through the local router only. No caller-supplied target. */
    public function receiveAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $this->throwReadOnly();
        $result = (new Backend())->configdpRun('system ha exec', ['request_sync', 'network', ''], false, 675);
        return json_decode($result, true) ?: ['status' => 'failed'];
    }

    public function syncAction()
    {
        $items = $this->request->getPost('items');
        if (!$this->request->isPost() || !is_array($items)) {
            return ['status' => 'failed', 'message' => 'one or more HA synchronization items are required'];
        }
        $requested = array_values(array_unique(array_filter(array_map(
            fn($item) => is_string($item) ? trim($item) : '',
            $items
        ))));
        if (count($requested) === 0 || array_filter($requested, fn($item) => !preg_match('/^[A-Za-z0-9_-]+$/D', $item))) {
            return ['status' => 'failed', 'message' => 'invalid HA synchronization item'];
        }

        $selected = $this->selectedSyncItems();
        foreach ($requested as $item) {
            if (!isset($selected[$item])) {
                return ['status' => 'failed', 'message' => sprintf('HA synchronization item %s is not enabled in High Availability settings', $item)];
            }
        }

        // One-time peer selection is explicitly restricted to the HA pfsync
        // neighbor, not any remote URL. This prevents forwarding HA credentials
        // to untrusted destinations.
        $target = trim((string)$this->request->getPost('target', 'string', ''));
        if ($target !== '') {
            $allowed = trim((string)(new Hasync())->pfsyncpeerip);
            if ($allowed === '' || filter_var($allowed, FILTER_VALIDATE_IP) === false || $target !== $allowed) {
                return ['status' => 'failed', 'message' => 'target must equal the configured HA pfsync peer'];
            }
        }
        if ($target === '') {
            $result = json_decode(
                (new Backend())->configdpRun('system ha deferred_enqueue', [implode(',', $requested)], false, 300),
                true
            );
            if (!is_array($result) || ($result['status'] ?? '') !== 'ok') {
                return [
                    'status' => 'failed',
                    'message' => is_array($result) ? trim((string)($result['message'] ?? 'HA synchronization failed')) : 'invalid HA synchronization response',
                ];
            }
            return [
                'status' => 'ok',
                'items' => $requested,
                'target' => '',
                'deferred' => !empty($result['deferred']),
            ];
        }

        $result = json_decode(
            (new Backend())->configdpRun('system ha exec', ['exec_sync', implode(',', $requested), $target], false, 300),
            true
        );
        if (!is_array($result) || ($result['status'] ?? '') !== 'ok') {
            return [
                'status' => 'failed',
                'message' => is_array($result) ? trim((string)($result['message'] ?? 'HA synchronization failed')) : 'invalid HA synchronization response',
            ];
        }
        return ['status' => 'ok', 'items' => $requested, 'target' => $target];
    }

    public function stopAction($service = null, $service_id = null)
    {
        if ($this->request->isPost()) {
            return $this->remoteServiceAction('stop', $service, $service_id);
        }
        return ["status" => "failed"];
    }

    public function startAction($service = null, $service_id = null)
    {
        if ($this->request->isPost()) {
            return $this->remoteServiceAction('start', $service, $service_id);
        }
        return ["status" => "failed"];
    }

    public function restartAction($service = null, $service_id = null)
    {
        if ($this->request->isPost()) {
            return $this->remoteServiceAction('restart', $service, $service_id);
        }
        return ["status" => "failed"];
    }

    public function restartAllAction($service = null, $service_id = null)
    {
        if ($this->request->isPost()) {
            $backend = new Backend();

            $services = json_decode((new Backend())->configdRun('system ha exec services'), true);
            if (!empty($services['response'])) {
                $backend->configdRun('system ha exec exec_sync');
                $backend->configdRun('system ha exec reload_templates');
                foreach ($services['response'] as $service) {
                    $backend->configdpRun('system ha exec', ['restart', $service['name'], $service['id'] ?? '']);
                }
                return ["status" => "ok", "count" =>  count($services['response'])];
            }

            return $this->remoteServiceAction('restart', $service, $service_id);
        }
        return ["status" => "failed"];
    }
}
