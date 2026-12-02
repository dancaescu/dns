import { useState, useEffect } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "../components/ui/card";
import { Button } from "../components/ui/button";
import { Input } from "../components/ui/input";
import { Label } from "../components/ui/label";
import { apiRequest } from "../lib/api";
import { Layout } from "../components/Layout";
import { toast, ToastContainer } from "../components/ui/toast";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "../components/ui/dialog";
import { Trash2, Plus, Edit2, Save, Shield, Database } from "lucide-react";

interface User {
  id: number;
  username: string;
  email: string;
  role: "superadmin" | "account_admin" | "user";
}

interface ACLRule {
  id: number;
  target: string;
  type: string;
  value: string;
  action: string;
  description: string | null;
  priority: number;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

interface CacheConfig {
  id?: number;
  enabled: boolean;
  cache_size_mb: number;
  cache_ttl_min: number;
  cache_ttl_max: number;
  upstream_servers: string;
}

function parseIpv4(value: string): number[] | null {
  const parts = value.split(".");
  if (parts.length !== 4) return null;
  const numbers = parts.map((part) => Number(part));
  if (numbers.some((num) => Number.isNaN(num) || num < 0 || num > 255)) return null;
  return numbers;
}

function compareIp(a: string, b: string): number {
  const a4 = parseIpv4(a);
  const b4 = parseIpv4(b);
  if (a4 && b4) {
    for (let i = 0; i < 4; i += 1) {
      if (a4[i] !== b4[i]) return a4[i] - b4[i];
    }
    return 0;
  }
  return a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" });
}

export function ACLManagement({
  onLogout,
  user,
  onImpersonate,
}: {
  onLogout: () => void;
  user: User | null;
  onImpersonate?: (token: string, user: User) => void;
}) {
  const [rules, setRules] = useState<ACLRule[]>([]);
  const [loading, setLoading] = useState(false);
  const [editingId, setEditingId] = useState<number | null>(null);
  const [activeTab, setActiveTab] = useState<"acl" | "cache">("acl");
  const [filterText, setFilterText] = useState("");
  const [filterTarget, setFilterTarget] = useState("all");
  const [filterType, setFilterType] = useState("all");
  const [filterAction, setFilterAction] = useState("all");
  const [filterEnabled, setFilterEnabled] = useState("all");
  const [ruleDialogOpen, setRuleDialogOpen] = useState(false);
  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false);
  const [ruleToDelete, setRuleToDelete] = useState<ACLRule | null>(null);
  const [bulkDeleteDialogOpen, setBulkDeleteDialogOpen] = useState(false);
  const [selectedRuleIds, setSelectedRuleIds] = useState<Set<number>>(new Set());
  const [deleteInProgress, setDeleteInProgress] = useState(false);

  // ACL Form State
  const [formData, setFormData] = useState({
    target: "system",
    type: "ip",
    value: "",
    action: "deny",
    description: "",
    priority: "100",
    enabled: true,
  });

  // Cache Config State
  const [cacheConfig, setCacheConfig] = useState<CacheConfig>({
    enabled: true,
    cache_size_mb: 256,
    cache_ttl_min: 60,
    cache_ttl_max: 86400,
    upstream_servers: "8.8.8.8,8.8.4.4,1.1.1.1,1.0.0.1",
  });

  useEffect(() => {
    loadRules();
    loadCacheConfig();
  }, []);

  async function loadRules() {
    try {
      setLoading(true);
      const response = await apiRequest<{ rules: ACLRule[] }>("/acl");
      setRules(response.rules);
    } catch (error) {
      console.error("Error loading ACL rules:", error);
      alert("Failed to load ACL rules");
    } finally {
      setLoading(false);
    }
  }

  async function loadCacheConfig() {
    try {
      const response = await apiRequest<{ config: CacheConfig }>("/acl/cache-config");
      setCacheConfig(response.config);
    } catch (error) {
      console.error("Error loading cache config:", error);
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    try {
      setLoading(true);

      const payload = {
        ...formData,
        priority: parseInt(formData.priority),
      };

      if (editingId) {
        await apiRequest(`/acl/${editingId}`, {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        setRules((prev) =>
          prev.map((rule) =>
            rule.id === editingId
              ? {
                  ...rule,
                  ...payload,
                  description: payload.description || null,
                  enabled: payload.enabled,
                  updated_at: new Date().toISOString(),
                }
              : rule
          )
        );
        toast.success("ACL rule updated successfully");
      } else {
        const response = await apiRequest<{ id: number }>("/acl", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        const now = new Date().toISOString();
        setRules((prev) => [
          ...prev,
          {
            id: response.id,
            target: payload.target,
            type: payload.type,
            value: payload.value,
            action: payload.action,
            description: payload.description || null,
            priority: payload.priority,
            enabled: payload.enabled,
            created_at: now,
            updated_at: now,
          },
        ]);
        toast.success("ACL rule created successfully");
      }

      resetForm();
    } catch (error: any) {
      toast.error(error.message || "Failed to save ACL rule");
    } finally {
      setLoading(false);
    }
  }

  function handleDelete(rule: ACLRule) {
    setRuleToDelete(rule);
    setDeleteDialogOpen(true);
  }

  async function confirmDelete() {
    if (!ruleToDelete) return;
    try {
      setDeleteInProgress(true);
      await apiRequest(`/acl/${ruleToDelete.id}`, { method: "DELETE" });
      toast.success("ACL rule deleted successfully");
      setDeleteDialogOpen(false);
      setRuleToDelete(null);
      setRules((prev) => prev.filter((rule) => rule.id !== ruleToDelete.id));
      setSelectedRuleIds((prev) => {
        const next = new Set(prev);
        next.delete(ruleToDelete.id);
        return next;
      });
    } catch (error: any) {
      toast.error(error.message || "Failed to delete ACL rule");
    } finally {
      setDeleteInProgress(false);
    }
  }

  function handleEdit(rule: ACLRule) {
    setFormData({
      target: rule.target,
      type: rule.type,
      value: rule.value,
      action: rule.action,
      description: rule.description || "",
      priority: rule.priority.toString(),
      enabled: rule.enabled,
    });
    setEditingId(rule.id);
    setRuleDialogOpen(true);
  }

  function resetForm() {
    setFormData({
      target: "system",
      type: "ip",
      value: "",
      action: "deny",
      description: "",
      priority: "100",
      enabled: true,
    });
    setEditingId(null);
    setRuleDialogOpen(false);
  }

  function openNewRuleDialog() {
    setFormData({
      target: "system",
      type: "ip",
      value: "",
      action: "deny",
      description: "",
      priority: "100",
      enabled: true,
    });
    setEditingId(null);
    setRuleDialogOpen(true);
  }

  function toggleSelectRule(id: number, checked: boolean) {
    setSelectedRuleIds((prev) => {
      const next = new Set(prev);
      if (checked) {
        next.add(id);
      } else {
        next.delete(id);
      }
      return next;
    });
  }

  function toggleSelectVisible() {
    const allSelected =
      sortedRules.length > 0 && sortedRules.every((rule) => selectedRuleIds.has(rule.id));
    setSelectedRuleIds((prev) => {
      const next = new Set(prev);
      for (const rule of sortedRules) {
        if (allSelected) {
          next.delete(rule.id);
        } else {
          next.add(rule.id);
        }
      }
      return next;
    });
  }

  async function confirmBulkDelete() {
    const ids = Array.from(selectedRuleIds);
    if (!ids.length) {
      setBulkDeleteDialogOpen(false);
      return;
    }
    try {
      setDeleteInProgress(true);
      const results = await Promise.allSettled(
        ids.map((id) => apiRequest(`/acl/${id}`, { method: "DELETE" }))
      );
      const succeeded: number[] = [];
      const failed: number[] = [];
      results.forEach((result, index) => {
        if (result.status === "fulfilled") {
          succeeded.push(ids[index]);
        } else {
          failed.push(ids[index]);
        }
      });

      if (succeeded.length) {
        setRules((prev) => prev.filter((rule) => !succeeded.includes(rule.id)));
        setSelectedRuleIds((prev) => {
          const next = new Set(prev);
          for (const id of succeeded) {
            next.delete(id);
          }
          return next;
        });
        toast.success(`Deleted ${succeeded.length} ACL rule${succeeded.length === 1 ? "" : "s"}.`);
      }
      if (failed.length) {
        toast.error(`Failed to delete ${failed.length} ACL rule${failed.length === 1 ? "" : "s"}.`);
      }
    } finally {
      setDeleteInProgress(false);
      setBulkDeleteDialogOpen(false);
    }
  }

  async function handleSaveCacheConfig(e: React.FormEvent) {
    e.preventDefault();
    try {
      setLoading(true);
      await apiRequest("/acl/cache-config", {
        method: "PUT",
        body: JSON.stringify(cacheConfig),
      });
      alert("Cache configuration updated successfully. Restart MyDNS to apply changes.");
    } catch (error: any) {
      alert(error.message || "Failed to update cache configuration");
    } finally {
      setLoading(false);
    }
  }

  const targetLabels: Record<string, string> = {
    system: "System-wide",
    master: "Master Zones",
    slave: "Slave Zones",
    cache: "DNS Caching",
    webui: "Web UI",
    doh: "DNS over HTTPS",
  };

  const typeLabels: Record<string, string> = {
    ip: "IP Address",
    network: "Network (CIDR)",
    country: "Country Code",
    asn: "ASN",
  };

  const filteredRules = rules.filter((rule) => {
    if (filterTarget !== "all" && rule.target !== filterTarget) return false;
    if (filterType !== "all" && rule.type !== filterType) return false;
    if (filterAction !== "all" && rule.action !== filterAction) return false;
    if (filterEnabled !== "all") {
      const wantEnabled = filterEnabled === "enabled";
      if (rule.enabled !== wantEnabled) return false;
    }
    if (filterText.trim()) {
      const haystack = [
        rule.target,
        rule.type,
        rule.value,
        rule.action,
        rule.description || "",
      ]
        .join(" ")
        .toLowerCase();
      if (!haystack.includes(filterText.trim().toLowerCase())) return false;
    }
    return true;
  });

  const sortedRules = [...filteredRules].sort((a, b) => {
    const byValue = compareIp(a.value, b.value);
    if (byValue !== 0) return byValue;
    const byTarget = a.target.localeCompare(b.target);
    if (byTarget !== 0) return byTarget;
    const byType = a.type.localeCompare(b.type);
    if (byType !== 0) return byType;
    return a.id - b.id;
  });

  return (
    <Layout onLogout={onLogout} user={user} onImpersonate={onImpersonate}>
      <ToastContainer />
      <Dialog
        open={deleteDialogOpen}
        onOpenChange={(open) => {
          setDeleteDialogOpen(open);
          if (!open) setRuleToDelete(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Delete ACL rule?</DialogTitle>
            <DialogDescription>
              This action permanently removes the rule and cannot be undone.
            </DialogDescription>
          </DialogHeader>
          {ruleToDelete && (
            <div className="rounded-md border bg-gray-50 px-3 py-2 text-sm mb-2">
              <div className="font-medium">
                {ruleToDelete.action.toUpperCase()} {ruleToDelete.type.toUpperCase()} {ruleToDelete.value}
              </div>
              <div className="text-gray-600">
                Target: {targetLabels[ruleToDelete.target] || ruleToDelete.target}
              </div>
              {ruleToDelete.description && (
                <div className="text-gray-600">Note: {ruleToDelete.description}</div>
              )}
            </div>
          )}
          <DialogFooter className="mt-6">
            <Button variant="outline" onClick={() => setDeleteDialogOpen(false)}>
              Cancel
            </Button>
            <Button variant="destructive" onClick={confirmDelete} disabled={deleteInProgress}>
              Delete Rule
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <Dialog
        open={ruleDialogOpen}
        onOpenChange={(open) => {
          if (!open) {
            resetForm();
          } else {
            setRuleDialogOpen(true);
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{editingId ? "Edit ACL Rule" : "Add New ACL Rule"}</DialogTitle>
            <DialogDescription>
              Define access control rules for the selected target and type.
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <Label htmlFor="target">Target</Label>
                <select
                  id="target"
                  value={formData.target}
                  onChange={(e) => setFormData({ ...formData, target: e.target.value })}
                  className="w-full px-3 py-2 border rounded-md"
                >
                  <option value="system">System-wide</option>
                  <option value="master">Master Zones</option>
                  <option value="slave">Slave Zones</option>
                  <option value="cache">DNS Caching</option>
                  <option value="webui">Web UI</option>
                  <option value="doh">DNS over HTTPS</option>
                </select>
              </div>

              <div>
                <Label htmlFor="type">Type</Label>
                <select
                  id="type"
                  value={formData.type}
                  onChange={(e) => setFormData({ ...formData, type: e.target.value })}
                  className="w-full px-3 py-2 border rounded-md"
                >
                  <option value="ip">IP Address</option>
                  <option value="network">Network (CIDR)</option>
                  <option value="country">Country Code</option>
                  <option value="asn">ASN</option>
                </select>
              </div>

              <div>
                <Label htmlFor="value">Value</Label>
                <Input
                  id="value"
                  value={formData.value}
                  onChange={(e) => setFormData({ ...formData, value: e.target.value })}
                  placeholder={
                    formData.type === "ip"
                      ? "192.168.1.1"
                      : formData.type === "network"
                      ? "192.168.0.0/24"
                      : formData.type === "country"
                      ? "US"
                      : "AS15169"
                  }
                  required
                />
              </div>

              <div>
                <Label htmlFor="action">Action</Label>
                <select
                  id="action"
                  value={formData.action}
                  onChange={(e) => setFormData({ ...formData, action: e.target.value })}
                  className="w-full px-3 py-2 border rounded-md"
                >
                  <option value="allow">Allow</option>
                  <option value="deny">Deny</option>
                </select>
              </div>

              <div>
                <Label htmlFor="priority">Priority</Label>
                <Input
                  id="priority"
                  type="number"
                  value={formData.priority}
                  onChange={(e) => setFormData({ ...formData, priority: e.target.value })}
                  min="1"
                  max="1000"
                />
                <p className="text-xs text-gray-500 mt-1">Lower numbers = higher priority</p>
              </div>

              <div className="flex items-center space-x-2">
                <input
                  type="checkbox"
                  id="enabled"
                  checked={formData.enabled}
                  onChange={(e) => setFormData({ ...formData, enabled: e.target.checked })}
                  className="rounded"
                />
                <Label htmlFor="enabled">Enabled</Label>
              </div>
            </div>

            <div>
              <Label htmlFor="description">Description (Optional)</Label>
              <Input
                id="description"
                value={formData.description}
                onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                placeholder="e.g., Block spam network"
              />
            </div>

            <DialogFooter className="mt-6">
              <Button type="button" variant="outline" onClick={resetForm}>
                Cancel
              </Button>
              <Button type="submit" disabled={loading}>
                <Save className="mr-2 h-4 w-4" />
                {editingId ? "Update Rule" : "Create Rule"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
      <Dialog open={bulkDeleteDialogOpen} onOpenChange={setBulkDeleteDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Delete selected ACL rules?</DialogTitle>
            <DialogDescription>
              This action permanently removes {selectedRuleIds.size} rule
              {selectedRuleIds.size === 1 ? "" : "s"}.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter className="mt-6">
            <Button variant="outline" onClick={() => setBulkDeleteDialogOpen(false)}>
              Cancel
            </Button>
            <Button variant="destructive" onClick={confirmBulkDelete} disabled={deleteInProgress}>
              Delete Rules
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <div className="space-y-6">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-3xl font-bold tracking-tight">Access Control & DNS Cache</h2>
            <p className="text-muted-foreground">
              Manage IP-based access control rules and DNS caching configuration
            </p>
          </div>
        </div>

        {/* Tab Navigation */}
        <div className="flex space-x-2 border-b">
          <button
            onClick={() => setActiveTab("acl")}
            className={`px-4 py-2 font-medium border-b-2 transition-colors ${
              activeTab === "acl"
                ? "border-blue-500 text-blue-600"
                : "border-transparent text-gray-500 hover:text-gray-700"
            }`}
          >
            <Shield className="inline-block mr-2 h-4 w-4" />
            Access Control Rules
          </button>
          <button
            onClick={() => setActiveTab("cache")}
            className={`px-4 py-2 font-medium border-b-2 transition-colors ${
              activeTab === "cache"
                ? "border-blue-500 text-blue-600"
                : "border-transparent text-gray-500 hover:text-gray-700"
            }`}
          >
            <Database className="inline-block mr-2 h-4 w-4" />
            DNS Cache Configuration
          </button>
        </div>

        {/* ACL Rules Tab */}
        {activeTab === "acl" && (
          <>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <Button
                onClick={openNewRuleDialog}
                variant="default"
              >
                <Plus className="mr-2 h-4 w-4" />
                Add ACL Rule
              </Button>
              <div className="flex flex-wrap items-center gap-3">
                <label className="flex items-center gap-2 text-sm text-gray-600">
                  <input
                    type="checkbox"
                    checked={
                      sortedRules.length > 0 &&
                      sortedRules.every((rule) => selectedRuleIds.has(rule.id))
                    }
                    onChange={toggleSelectVisible}
                    className="rounded"
                    disabled={sortedRules.length === 0}
                  />
                  Select visible
                </label>
                {selectedRuleIds.size > 0 && (
                  <span className="text-sm text-gray-500">
                    Selected: {selectedRuleIds.size}
                  </span>
                )}
                <Button
                  variant="destructive"
                  size="sm"
                  onClick={() => setBulkDeleteDialogOpen(true)}
                  disabled={selectedRuleIds.size === 0}
                >
                  Delete Selected
                </Button>
              </div>
            </div>

            <Card>
              <CardHeader>
                <CardTitle>Filters</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 gap-4 md:grid-cols-6">
                  <div className="md:col-span-2">
                    <Label htmlFor="acl_filter">Search</Label>
                    <Input
                      id="acl_filter"
                      value={filterText}
                      onChange={(e) => setFilterText(e.target.value)}
                      placeholder="IP, target, action, description..."
                    />
                  </div>
                  <div>
                    <Label htmlFor="filter_target">Target</Label>
                    <select
                      id="filter_target"
                      value={filterTarget}
                      onChange={(e) => setFilterTarget(e.target.value)}
                      className="w-full px-3 py-2 border rounded-md"
                    >
                      <option value="all">All</option>
                      <option value="system">System-wide</option>
                      <option value="master">Master Zones</option>
                      <option value="slave">Slave Zones</option>
                      <option value="cache">DNS Caching</option>
                      <option value="webui">Web UI</option>
                      <option value="doh">DNS over HTTPS</option>
                    </select>
                  </div>
                  <div>
                    <Label htmlFor="filter_type">Type</Label>
                    <select
                      id="filter_type"
                      value={filterType}
                      onChange={(e) => setFilterType(e.target.value)}
                      className="w-full px-3 py-2 border rounded-md"
                    >
                      <option value="all">All</option>
                      <option value="ip">IP Address</option>
                      <option value="network">Network (CIDR)</option>
                      <option value="country">Country Code</option>
                      <option value="asn">ASN</option>
                    </select>
                  </div>
                  <div>
                    <Label htmlFor="filter_action">Action</Label>
                    <select
                      id="filter_action"
                      value={filterAction}
                      onChange={(e) => setFilterAction(e.target.value)}
                      className="w-full px-3 py-2 border rounded-md"
                    >
                      <option value="all">All</option>
                      <option value="allow">Allow</option>
                      <option value="deny">Deny</option>
                    </select>
                  </div>
                  <div>
                    <Label htmlFor="filter_enabled">Status</Label>
                    <select
                      id="filter_enabled"
                      value={filterEnabled}
                      onChange={(e) => setFilterEnabled(e.target.value)}
                      className="w-full px-3 py-2 border rounded-md"
                    >
                      <option value="all">All</option>
                      <option value="enabled">Enabled</option>
                      <option value="disabled">Disabled</option>
                    </select>
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>
                  ACL Rules ({sortedRules.length} of {rules.length})
                </CardTitle>
              </CardHeader>
              <CardContent>
                {loading ? (
                  <div className="text-center py-8">Loading...</div>
                ) : sortedRules.length === 0 ? (
                  <div className="text-center py-8 text-muted-foreground">
                    No ACL rules match the current filters.
                  </div>
                ) : (
                  <div className="space-y-2">
                    {sortedRules.map((rule) => (
                      <div
                        key={rule.id}
                        className={`border rounded-lg p-4 ${rule.enabled ? "" : "opacity-50"}`}
                      >
                        <div className="flex items-start justify-between gap-4">
                          <div className="flex items-start gap-3 flex-1">
                            <input
                              type="checkbox"
                              checked={selectedRuleIds.has(rule.id)}
                              onChange={(e) => toggleSelectRule(rule.id, e.target.checked)}
                              className="mt-1 rounded"
                            />
                            <div className="flex-1">
                            <div className="flex items-center space-x-2 mb-2">
                              <span className={`px-2 py-1 rounded text-xs font-medium ${
                                rule.action === "allow"
                                  ? "bg-green-100 text-green-800"
                                  : "bg-red-100 text-red-800"
                              }`}>
                                {rule.action.toUpperCase()}
                              </span>
                              <span className="px-2 py-1 rounded text-xs font-medium bg-blue-100 text-blue-800">
                                {targetLabels[rule.target] || rule.target}
                              </span>
                              <span className="px-2 py-1 rounded text-xs font-medium bg-gray-100 text-gray-800">
                                {typeLabels[rule.type] || rule.type}: {rule.value}
                              </span>
                              <span className="text-xs text-gray-500">Priority: {rule.priority}</span>
                              {!rule.enabled && (
                                <span className="px-2 py-1 rounded text-xs font-medium bg-gray-200 text-gray-600">
                                  DISABLED
                                </span>
                              )}
                            </div>
                            {rule.description && (
                              <p className="text-sm text-muted-foreground">{rule.description}</p>
                            )}
                            <p className="text-xs text-gray-400 mt-1">
                              Created: {new Date(rule.created_at).toLocaleString()}
                            </p>
                            </div>
                          </div>
                          <div className="flex space-x-2">
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() => handleEdit(rule)}
                            >
                              <Edit2 className="h-4 w-4" />
                            </Button>
                            <Button
                              size="sm"
                              variant="destructive"
                              onClick={() => handleDelete(rule)}
                              disabled={deleteInProgress}
                            >
                              <Trash2 className="h-4 w-4" />
                            </Button>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          </>
        )}

        {/* Cache Configuration Tab */}
        {activeTab === "cache" && (
          <Card>
            <CardHeader>
              <CardTitle>DNS Cache Configuration</CardTitle>
              <p className="text-sm text-muted-foreground">
                Configure DNS caching behavior. Requires MyDNS restart to take effect.
              </p>
            </CardHeader>
            <CardContent>
              <form onSubmit={handleSaveCacheConfig} className="space-y-4">
                <div className="flex items-center space-x-2">
                  <input
                    type="checkbox"
                    id="cache_enabled"
                    checked={cacheConfig.enabled}
                    onChange={(e) =>
                      setCacheConfig({ ...cacheConfig, enabled: e.target.checked })
                    }
                    className="rounded"
                  />
                  <Label htmlFor="cache_enabled">Enable DNS Caching</Label>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <Label htmlFor="cache_size_mb">Cache Size (MB)</Label>
                    <Input
                      id="cache_size_mb"
                      type="number"
                      value={cacheConfig.cache_size_mb}
                      onChange={(e) =>
                        setCacheConfig({ ...cacheConfig, cache_size_mb: parseInt(e.target.value) })
                      }
                      min="1"
                      max="4096"
                    />
                    <p className="text-xs text-gray-500 mt-1">1-4096 MB</p>
                  </div>

                  <div>
                    <Label htmlFor="cache_ttl_min">Minimum TTL (seconds)</Label>
                    <Input
                      id="cache_ttl_min"
                      type="number"
                      value={cacheConfig.cache_ttl_min}
                      onChange={(e) =>
                        setCacheConfig({ ...cacheConfig, cache_ttl_min: parseInt(e.target.value) })
                      }
                      min="1"
                      max="86400"
                    />
                    <p className="text-xs text-gray-500 mt-1">1-86400 seconds</p>
                  </div>

                  <div>
                    <Label htmlFor="cache_ttl_max">Maximum TTL (seconds)</Label>
                    <Input
                      id="cache_ttl_max"
                      type="number"
                      value={cacheConfig.cache_ttl_max}
                      onChange={(e) =>
                        setCacheConfig({ ...cacheConfig, cache_ttl_max: parseInt(e.target.value) })
                      }
                      min="60"
                      max="604800"
                    />
                    <p className="text-xs text-gray-500 mt-1">60-604800 seconds (1 week)</p>
                  </div>

                  <div className="md:col-span-2">
                    <Label htmlFor="upstream_servers">Upstream DNS Servers</Label>
                    <Input
                      id="upstream_servers"
                      value={cacheConfig.upstream_servers}
                      onChange={(e) =>
                        setCacheConfig({ ...cacheConfig, upstream_servers: e.target.value })
                      }
                      placeholder="8.8.8.8,8.8.4.4,1.1.1.1,1.0.0.1"
                    />
                    <p className="text-xs text-gray-500 mt-1">
                      Comma-separated list of IP addresses or IP:PORT
                    </p>
                  </div>
                </div>

                <div className="flex space-x-2">
                  <Button type="submit" disabled={loading}>
                    <Save className="mr-2 h-4 w-4" />
                    Save Configuration
                  </Button>
                </div>

                <div className="mt-6 p-4 bg-yellow-50 border border-yellow-200 rounded-md">
                  <h4 className="font-semibold text-yellow-800 mb-2">Important Notes:</h4>
                  <ul className="text-sm text-yellow-700 space-y-1 list-disc list-inside">
                    <li>Changes require MyDNS server restart: <code className="bg-yellow-100 px-1">systemctl restart mydns</code></li>
                    <li>Configuration is stored in database and takes precedence over <code className="bg-yellow-100 px-1">mydns.conf</code></li>
                    <li>Slave servers without MySQL will use <code className="bg-yellow-100 px-1">mydns.conf</code> settings</li>
                  </ul>
                </div>
              </form>
            </CardContent>
          </Card>
        )}
      </div>
    </Layout>
  );
}
