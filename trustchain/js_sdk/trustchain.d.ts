/**
 * TypeScript definitions for TrustChain JavaScript SDK
 */

export interface TrustChainOptions {
    timeout?: number;
    retries?: number;
    autoVerify?: boolean;
}

export interface ClientStats {
    totalCalls: number;
    successfulCalls: number;
    failedCalls: number;
    verificationSuccess: number;
    verificationFailed: number;
    successRate: string;
    verificationRate: string;
}

export interface ServerStats {
    total_tools: number;
    total_calls: number;
    cache_size: number;
    uptime_seconds: number;
    version: string;
}

export interface ToolInfo {
    name: string;
    description: string;
    is_async: boolean;
}

export interface HealthStatus {
    status: string;
    version: string;
    timestamp: number;
}

export interface WebSocketMessage {
    type: string;
    [key: string]: any;
}

export declare class TrustChainError extends Error {
    code: string | null;
    details: any;
    
    constructor(message: string, code?: string | null, details?: any);
}

export declare class VerificationError extends TrustChainError {
    signature: string | null;
    
    constructor(message: string, signature?: string | null);
}

export declare class SignedResponse {
    tool_id: string;
    data: any;
    signature: string;
    signature_id: string;
    timestamp: number;
    nonce: string | null;
    is_verified: boolean;
    /** Preserved on decoding; declared profiles require the Python verifier. */
    canon?: string | null;
    alg?: 'ed25519' | 'ed25519+ml-dsa-65' | 'ml-dsa-65' | null;
    parent_signatures?: string[] | null;
    signer_role?: string | null;
    custody?: Record<string, unknown> | null;
    input_hash?: string | null;
    parent_signature?: string | null;
    metadata?: Record<string, unknown> | null;
    certificate?: Record<string, unknown> | null;
    tsa_proof?: Record<string, unknown> | null;
    
    constructor(data: {
        tool_id: string;
        data: any;
        signature: string;
        signature_id?: string;
        timestamp?: number;
        nonce?: string | null;
        is_verified?: boolean;
        canon?: string | null;
        alg?: 'ed25519' | 'ed25519+ml-dsa-65' | 'ml-dsa-65' | null;
        parent_signatures?: string[] | null;
        signer_role?: string | null;
        custody?: Record<string, unknown> | null;
        input_hash?: string | null;
        parent_signature?: string | null;
        metadata?: Record<string, unknown> | null;
        certificate?: Record<string, unknown> | null;
        tsa_proof?: Record<string, unknown> | null;
    });
    
    toDict(): {
        tool_id: string;
        data: any;
        signature: string;
        signature_id: string;
        timestamp: number;
        nonce: string | null;
        is_verified: boolean;
        canon?: string | null;
        alg?: 'ed25519' | 'ed25519+ml-dsa-65' | 'ml-dsa-65' | null;
        parent_signatures?: string[] | null;
        signer_role?: string | null;
        custody?: Record<string, unknown> | null;
        input_hash?: string | null;
        parent_signature?: string | null;
        metadata?: Record<string, unknown> | null;
        certificate?: Record<string, unknown> | null;
        tsa_proof?: Record<string, unknown> | null;
    };
    
    getSignaturePreview(): string;
    getFormattedTimestamp(): string;
}

export declare class TrustChainClient {
    baseUrl: string;
    options: TrustChainOptions;
    websocket: WebSocket | null;
    stats: ClientStats;
    
    constructor(baseUrl?: string, options?: TrustChainOptions);
    
    callTool(toolName: string, parameters?: Record<string, any>, nonce?: string | null): Promise<SignedResponse>;
    verify(signedResponse: SignedResponse): Promise<boolean>;
    getTools(): Promise<ToolInfo[]>;
    getServerStats(): Promise<ServerStats>;
    getClientStats(): ClientStats;
    healthCheck(): Promise<HealthStatus>;
    
    connectWebSocket(onMessage?: ((message: WebSocketMessage) => void) | null): Promise<void>;
    disconnectWebSocket(): void;
    onWebSocketMessage(id: string, callback: (message: WebSocketMessage) => void): void;
    offWebSocketMessage(id: string): void;
}

export declare const TrustChainUtils: {
    generateNonce(): string;
    formatExecutionTime(ms: number): string;
    validateToolName(name: string): boolean;
};

// Default export for CommonJS compatibility
declare const _default: {
    TrustChainClient: typeof TrustChainClient;
    SignedResponse: typeof SignedResponse;
    TrustChainError: typeof TrustChainError;
    VerificationError: typeof VerificationError;
    TrustChainUtils: typeof TrustChainUtils;
    TrustChainVerifier: typeof TrustChainVerifier;
};

export default _default;

export declare class TrustChainVerifier {
    constructor(options: {publicKey?: string; publicKeyUrl?: string});
    initialize(): Promise<this>;
    verify(response: SignedResponse | Record<string, unknown>): Promise<boolean>;
    verifyChain(chain: SignedResponse[]): Promise<boolean>;
}
