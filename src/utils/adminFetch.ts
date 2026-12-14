export function adminFetch(input:string, init:RequestInit={}) {
 return fetch(input,{...init,cache:'no-store',credentials:'same-origin'});
}
