export interface TokenPayload {
    [key: string]: any;
    exp?: number;
}
export declare const createToken: (payload: TokenPayload, secret: string, expiresInSeconds?: number) => string;
export declare const verifyToken: (token: string, secret: string) => TokenPayload;
export declare const devat: {
    createToken: (payload: TokenPayload, secret: string, expiresInSeconds?: number) => string;
    verifyToken: (token: string, secret: string) => TokenPayload;
};
