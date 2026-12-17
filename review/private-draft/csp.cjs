const digest=html=>'sha256-'+require('node:crypto').createHash('sha256').update(html.split('<script>')[1].split('</script>')[0].replace(/\r\n?/g,'\n')).digest('base64');
module.exports=(original,changed)=>{
 const old=digest(original);
 if(original.split(old).length!==2||changed.split(old).length!==2)throw Error('Unexpected CSP digest');
 return changed.replace(old,digest(changed));
};
