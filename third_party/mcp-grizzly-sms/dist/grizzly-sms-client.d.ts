export interface ActivationRequest {
    service: string;
    country?: number | string;
    operator?: string;
    forward?: number;
    ref?: string;
    maxPrice?: number;
    providerIds?: string;
    exceptProviderIds?: string;
    phoneException?: string;
    activationType?: number;
    ref_id?: string;
}
export interface Activation {
    id: string;
    phone: string;
    activationId: string;
    service: string;
    status: string;
    code?: string;
    createdAt: string;
}
export interface Balance {
    balance: number;
    currency: string;
}
export interface ServicePrice {
    service: string;
    country: number;
    price: number;
    count: number;
}
export declare class GrizzlySMSClient {
    private client;
    private apiKey;
    constructor(apiKey: string, baseURL?: string);
    private makeRequest;
    getBalance(includeReserve?: boolean): Promise<Balance>;
    getNumber(request: ActivationRequest, version?: 'v1' | 'v2'): Promise<{
        activationId: string;
        phone: string;
        [key: string]: any;
    }>;
    setStatus(activationId: string, status: number): Promise<{
        status: string;
    }>;
    getStatus(activationId: string): Promise<{
        status: string;
        code?: string;
    }>;
    getPrices(country?: number | string, service?: string, version?: 'v1' | 'v2' | 'v3'): Promise<any>;
    getCountries(): Promise<any>;
    getServices(): Promise<any>;
    getWallet(coin?: string, network?: string): Promise<{
        wallet_address: string;
    }>;
}
//# sourceMappingURL=grizzly-sms-client.d.ts.map