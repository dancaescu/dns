import { useEffect, useState } from "react";
import { Button } from "./ui/button";
import { useNavigate } from "react-router-dom";
import { Settings, LifeBuoy, LogOut } from "lucide-react";
import { apiRequest } from "../lib/api";

interface User {
  id: number;
  username: string;
  email: string;
  role: "superadmin" | "account_admin" | "user";
}

interface UnifiedHeaderProps {
  title?: string;
  subtitle?: string;
  onLogout: () => void;
  onSupportClick?: () => void;
  user?: User | null;
  onImpersonate?: (token: string, user: User) => void;
}

export function UnifiedHeader({ title, subtitle, onLogout, onSupportClick, user, onImpersonate }: UnifiedHeaderProps) {
  const navigate = useNavigate();
  const [users, setUsers] = useState<User[]>([]);
  const [impersonateLoading, setImpersonateLoading] = useState(false);
  const [selectedUserId, setSelectedUserId] = useState<string>("");

  useEffect(() => {
    if (user?.role !== "superadmin") {
      setUsers([]);
      return;
    }

    setImpersonateLoading(true);
    apiRequest<{ users: User[] }>("/users")
      .then((response) => {
        const sorted = [...response.users].sort((a, b) => a.username.localeCompare(b.username));
        setUsers(sorted);
      })
      .catch((error) => {
        console.error("Failed to load users for impersonation:", error);
        setUsers([]);
      })
      .finally(() => {
        setImpersonateLoading(false);
      });
  }, [user?.role]);

  useEffect(() => {
    if (user) {
      setSelectedUserId(String(user.id));
    } else {
      setSelectedUserId("");
    }
  }, [user?.id]);

  const handleImpersonate = async (nextId: string) => {
    if (!user || !onImpersonate) return;
    if (!nextId) return;
    if (String(user.id) === nextId) {
      setSelectedUserId(nextId);
      return;
    }

    setImpersonateLoading(true);
    try {
      const response = await apiRequest<{ user: User; sessionToken: string }>("/auth/impersonate", {
        method: "POST",
        body: JSON.stringify({ userId: Number(nextId) }),
      });
      onImpersonate(response.sessionToken, response.user);
      setSelectedUserId(String(response.user.id));
    } catch (error) {
      console.error("Impersonation failed:", error);
      setSelectedUserId(String(user.id));
      alert("Failed to impersonate user");
    } finally {
      setImpersonateLoading(false);
    }
  };

  return (
    <header className="sticky top-0 z-50 flex items-center justify-between border-b border-border/50 bg-white/80 backdrop-blur-lg px-8 py-4 elevation-2">
      {/* Page Title (optional, can be hidden if using breadcrumbs) */}
      {title && (
        <div>
          <h1 className="text-xl font-bold text-gray-900">{title}</h1>
          {subtitle && <p className="text-sm text-muted-foreground mt-0.5">{subtitle}</p>}
        </div>
      )}

      {/* Spacer when no title */}
      {!title && <div />}

      {/* User Actions */}
      <div className="flex items-center gap-2">
        {user?.role === "superadmin" && (
          <div className="flex items-center gap-2">
            <span className="text-xs text-gray-500">Impersonate</span>
            <select
              value={selectedUserId}
              onChange={(e) => handleImpersonate(e.target.value)}
              disabled={impersonateLoading || users.length === 0}
              className="h-8 rounded-md border border-gray-200 bg-white px-2 text-xs text-gray-700 shadow-sm"
            >
              {users.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.username} ({u.email})
                </option>
              ))}
            </select>
          </div>
        )}
        <Button variant="ghost" size="sm" onClick={() => navigate("/my-settings")} className="gap-2">
          <Settings className="h-4 w-4" />
          My Settings
        </Button>

        {onSupportClick && (
          <Button variant="ghost" size="sm" onClick={onSupportClick} className="gap-2">
            <LifeBuoy className="h-4 w-4" />
            Support
          </Button>
        )}

        <Button variant="ghost" size="sm" onClick={onLogout} className="gap-2">
          <LogOut className="h-4 w-4" />
          Logout
        </Button>
      </div>
    </header>
  );
}
